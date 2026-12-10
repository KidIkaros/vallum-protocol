// SPDX-License-Identifier: Apache-2.0

//! Integration tests for the `PeerVerifier` seam: static pinning, dial/accept,
//! and refusal behavior.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(all(feature = "origin-crypto", feature = "os-rng"))]
mod with_crypto {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vallum_protocol::{CryptoSuite, StaticIdentity, Suite};
    use vallum_tokio::verify::{accept, dial, parse_pin_file, PeerPin, PinFileError};
    use vallum_tokio::{PeerVerifier, PinVerifier, StreamError};

    fn identity(suite: Suite, seed: u8) -> StaticIdentity {
        StaticIdentity::generate(&suite, &[seed; 32]).expect("identity")
    }

    fn pin_of(suite: Suite, id: &StaticIdentity) -> PeerPin {
        PeerPin::new(suite, id.to_peer())
    }

    /// Mutual peering: both sides pin each other with `pin_both`, the
    /// service-to-service shape. Dial must complete and carry data both ways.
    #[tokio::test]
    async fn pinned_peering_roundtrips() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let bob = identity(suite, 0xB0);

        let mut alice_ver = PinVerifier::new();
        alice_ver.pin_both("payments", pin_of(suite, &bob));
        let mut bob_ver = PinVerifier::new();
        bob_ver.pin_both("alice", pin_of(suite, &alice));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let mut stream = accept(tcp, &suite, &bob, &bob_ver)
                .await
                .expect("accept vallum");
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.expect("read");
            assert_eq!(&buf, b"hello");
            stream.write_all(b"world").await.expect("write");
        });

        let mut client = dial(addr, "payments", &alice, &alice_ver)
            .await
            .expect("dial");
        client.write_all(b"hello").await.expect("write");
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"world");
        server.await.expect("join");
    }

    /// A target with no pin is refused before the network is even consulted:
    /// there is no unverified fallback path to accidentally benefit from.
    #[tokio::test]
    async fn unpinned_target_refused_before_connect() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let verifier = PinVerifier::new();

        // Nothing listens on this address — if the refusal did not precede
        // the TCP connect, the error would be Io, not VerifierRefused.
        let err = dial("127.0.0.1:1", "no-such-service", &alice, &verifier)
            .await
            .err()
            .expect("must fail");
        assert!(
            matches!(err, StreamError::VerifierRefused),
            "expected VerifierRefused, got {err:?}"
        );
        assert_eq!(err.code(), "stream.verifier_refused");
    }

    /// An initiator the responder has not admitted is refused — and because
    /// the hint never resolves, the responder sends nothing: the caller
    /// observes a failed handshake, not a reason.
    #[tokio::test]
    async fn unadmitted_peer_refused_inbound() {
        let suite = Suite::preferred();
        let carol = identity(suite, 0xC0);
        let bob = identity(suite, 0xB0);

        // Carol pins bob so her own dial-side resolution succeeds.
        let mut carol_ver = PinVerifier::new();
        carol_ver.pin_target("bob", pin_of(suite, &bob));
        // Bob admits nobody.
        let bob_ver = PinVerifier::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            accept(tcp, &suite, &bob, &bob_ver).await
        });

        // Carol's handshake cannot complete: bob closes after refusal.
        let client = dial(addr, "bob", &carol, &carol_ver).await;
        assert!(client.is_err(), "unadmitted initiator must not complete");

        let server_result = server.await.expect("join");
        let err = server_result.err().expect("server must refuse");
        assert!(
            matches!(err, StreamError::VerifierRefused),
            "expected VerifierRefused, got {err:?}"
        );
    }

    /// A wrong-pin dial — expecting the wrong identity for a target — fails
    /// cryptographically in the handshake, not by verifier refusal: the pin
    /// existed, the responder just isn't who it claims.
    #[tokio::test]
    async fn wrong_identity_pin_fails_in_handshake() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let bob = identity(suite, 0xB0);
        let mallory = identity(suite, 0x4A);

        // Alice pins "service" to MALLORY's identity, but BOB is serving.
        let mut alice_ver = PinVerifier::new();
        alice_ver.pin_target("service", pin_of(suite, &mallory));
        let mut bob_ver = PinVerifier::new();
        bob_ver.admit_peer(pin_of(suite, &alice));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let _ = accept(tcp, &suite, &bob, &bob_ver).await;
        });

        let client = dial(addr, "service", &alice, &alice_ver).await;
        assert!(client.is_err(), "wrong-pin dial must fail the handshake");
    }

    #[test]
    fn pin_verifier_unit_behavior() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);

        let mut verifier = PinVerifier::new();
        assert!(verifier.expect("anything").is_none());

        let pin = pin_of(suite, &alice);
        let hint = pin.hint();
        assert!(verifier.admit(&hint).is_none());

        verifier.pin_both("alice", pin);
        assert!(verifier.expect("alice").is_some());
        assert!(verifier.admit(&hint).is_some());

        // A zeroed hint matches nobody.
        assert!(verifier
            .admit(&[0u8; vallum_protocol::sans_io::core::handshake::PEER_HINT_SIZE])
            .is_none());
    }

    #[test]
    fn pin_file_parsing() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let bob = identity(suite, 0xB0);
        let alice_line = alice.to_public_line(suite.suite_id());
        let bob_line = bob.to_public_line(suite.suite_id());

        let content = format!("# fleet pins\n\nalice {alice_line}\n- {bob_line}\n");
        let verifier = parse_pin_file(&content).expect("parse");
        assert!(verifier.expect("alice").is_some());
        assert!(verifier.expect("bob").is_none(), "dash pins admit only");

        // bob's admission hint resolves.
        let bob_pin = pin_of(suite, &bob);
        assert!(verifier.admit(&bob_pin.hint()).is_some());

        assert_eq!(
            parse_pin_file("alice\n").err(),
            Some(PinFileError::MissingLine(1))
        );
        assert_eq!(
            parse_pin_file("alice not-a-line\n").err(),
            Some(PinFileError::BadPublicLine(1))
        );
        assert_eq!(
            parse_pin_file(format!("a {alice_line} extra\n").as_str()).err(),
            Some(PinFileError::ExtraFields(1))
        );
    }
}
