// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Handshake read deadlines (slowloris bound) and the accept concurrency gate.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[cfg(all(feature = "origin-crypto", feature = "os-rng"))]
mod with_crypto {
    use std::time::Duration;

    use tokio::io::{duplex, AsyncWriteExt};
    use vallum_protocol::{HandshakeConfig, StaticIdentity, Suite};
    use vallum_tokio::{AcceptGate, StreamError, VallumStream};

    fn identity(suite: Suite, seed: u8) -> StaticIdentity {
        StaticIdentity::generate(&suite, &[seed; 32]).expect("identity")
    }

    /// A peer that opens the transport and then says nothing must not hold
    /// handshake state open forever: the read deadline disconnects it.
    #[tokio::test]
    async fn a_stalled_handshake_read_times_out() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let bob = identity(suite, 0xB0);
        let bob_peer = bob.to_peer();
        let (client, mut server) = duplex(256 * 1024);

        // The silent peer: keep the socket open, send nothing.
        let silent = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let _ = server.shutdown().await;
        });

        let config = HandshakeConfig::new(suite, &alice, &bob_peer)
            .with_handshake_read_timeout(Some(Duration::from_millis(100)));
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            VallumStream::connect(client, config),
        )
        .await
        .expect("the deadline must fire well before the test timeout")
        .expect_err("a silent peer cannot complete the handshake");
        assert!(
            matches!(&err, StreamError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut),
            "expected a timed-out handshake read, got {err:?}"
        );
        silent.abort();
    }

    /// The deadline is a handshake-phase bound only: an established stream
    /// may idle far longer than it and still carry traffic.
    #[tokio::test]
    async fn an_established_stream_idles_beyond_the_handshake_deadline() {
        let suite = Suite::preferred();
        let alice = identity(suite, 0xA1);
        let bob = identity(suite, 0xB0);
        let alice_peer = alice.to_peer();
        let bob_peer = bob.to_peer();
        let (client, server) = duplex(256 * 1024);

        let deadline = Some(Duration::from_millis(100));
        let server_task = tokio::spawn(async move {
            let config = HandshakeConfig::new(suite, &bob, &alice_peer)
                .with_handshake_read_timeout(deadline);
            let mut stream = VallumStream::accept(server, config).await.expect("accept");
            // Idle well past the handshake deadline, then echo one message.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let msg = stream.recv_message().await.expect("recv").expect("message");
            stream.send_message(&msg).await.expect("send");
        });

        let config =
            HandshakeConfig::new(suite, &alice, &bob_peer).with_handshake_read_timeout(deadline);
        let mut stream = VallumStream::connect(client, config)
            .await
            .expect("connect");
        stream.send_message(b"after the idle").await.expect("send");
        let reply = stream.recv_message().await.expect("recv").expect("reply");
        assert_eq!(reply, b"after the idle");
        server_task.await.expect("join");
    }

    /// The accept gate caps in-flight connections and frees slots on drop.
    #[tokio::test]
    async fn accept_gate_caps_concurrency_and_releases_on_drop() {
        let gate = AcceptGate::new(2);
        let first = gate.try_acquire().expect("first slot");
        let second = gate.try_acquire().expect("second slot");
        assert!(gate.try_acquire().is_none(), "the cap must refuse a third");
        drop(first);
        let third = gate.try_acquire().expect("a freed slot is reusable");
        drop(second);
        drop(third);
        let _a = gate.acquire().await;
        let _b = gate.acquire().await;
        assert!(gate.try_acquire().is_none());
    }
}
