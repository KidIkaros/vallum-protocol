// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Integration tests for `vallum-tokio`.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[test]
fn stream_error_unexpected_eof_reports_machine_code() {
    let err = vallum_tokio::StreamError::UnexpectedEof;
    assert_eq!(err.code(), "stream.unexpected_eof");
    assert_eq!(err.to_string(), "unexpected EOF on vallum stream");
}

#[cfg(feature = "origin-crypto")]
mod with_origin_crypto {
    use std::num::NonZeroU32;

    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    #[cfg(feature = "os-rng")]
    use tokio::net::{TcpListener, TcpStream};
    use vallum_protocol::{
        DeterministicAccept, DeterministicInit, HandshakeConfig, StaticIdentity, Suite,
    };
    use vallum_tokio::{StreamError, VallumStream, MAX_STREAM_CHUNK};

    #[cfg(feature = "os-rng")]
    use vallum_protocol::identity;

    #[tokio::test]
    async fn deterministic_handshake_and_multi_chunk_async_io_over_duplex() {
        let suite = Suite::preferred();
        let alice = StaticIdentity::generate(&suite, &[0x11; 32]).expect("alice");
        let bob = StaticIdentity::generate(&suite, &[0x22; 32]).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let (client_io, server_io) = duplex(1024);

        let cfg_a = HandshakeConfig::new(suite, &alice, &bob_pub);
        let cfg_b = HandshakeConfig::new(suite, &bob, &alice_pub);

        let init_inputs = DeterministicInit::new(
            NonZeroU32::new(10).expect("non-zero"),
            vallum_protocol::Tai64n::from_unix(1_700_000_000, 0),
            [0x33; 32],
        );
        let accept_inputs =
            DeterministicAccept::new(NonZeroU32::new(20).expect("non-zero"), [0x44; 32]);

        let (client_res, server_res) = tokio::join!(
            VallumStream::connect_deterministic(client_io, cfg_a, init_inputs),
            VallumStream::accept_deterministic(server_io, cfg_b, accept_inputs),
        );
        let mut client = client_res.expect("client connect");
        let mut server = server_res.expect("server accept");

        assert_eq!(client.channel().transcript(), server.channel().transcript());

        // Larger than MAX_STREAM_CHUNK so AsyncWrite splits across multiple encrypted frames.
        let big_payload: Vec<u8> = (0..(MAX_STREAM_CHUNK * 2 + 321))
            .map(|i| (i % 251) as u8)
            .collect();

        let (write_res, read_res) = tokio::join!(
            async {
                client.write_all(&big_payload).await?;
                client.shutdown().await
            },
            async {
                let mut out = Vec::new();
                server.read_to_end(&mut out).await?;
                Ok::<_, std::io::Error>(out)
            }
        );
        write_res.expect("client write_all + shutdown");
        assert_eq!(read_res.expect("server read_to_end"), big_payload);
    }

    #[cfg(feature = "os-rng")]
    #[tokio::test]
    async fn tcp_loopback_discrete_messages_and_identify_flow() {
        let suite = Suite::preferred();
        let alice = identity::generate_with_signing(&suite).expect("alice");
        let bob = identity::generate_with_signing(&suite).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept tcp");
            let pending = VallumStream::identify(tcp, &suite, &bob)
                .await
                .expect("identify");
            assert_eq!(pending.info().suite_id(), suite.id());
            let mut server = pending
                .accept(HandshakeConfig::new(suite, &bob, &alice_pub))
                .await
                .expect("accept identified");

            let first = server
                .recv_message()
                .await
                .expect("recv first")
                .expect("some first");
            assert_eq!(first, b"hello over vallum-tokio");
            let second = server
                .recv_message()
                .await
                .expect("recv second")
                .expect("some second");
            assert_eq!(second, b"padded frame");
            assert!(server.recv_message().await.expect("clean eof").is_none());
        });

        let tcp = TcpStream::connect(addr).await.expect("connect tcp");
        let mut client = VallumStream::connect(tcp, HandshakeConfig::new(suite, &alice, &bob_pub))
            .await
            .expect("client handshake");
        client
            .send_message(b"hello over vallum-tokio")
            .await
            .expect("send first");
        client
            .send_message_padded(b"padded frame", 256)
            .await
            .expect("send padded");
        client.shutdown().await.expect("shutdown");

        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn truncated_frame_returns_unexpected_eof_and_tampered_frame_fails() {
        let suite = Suite::preferred();
        let alice = StaticIdentity::generate(&suite, &[0x55; 32]).expect("alice");
        let bob = StaticIdentity::generate(&suite, &[0x66; 32]).expect("bob");
        let alice_pub = alice.to_peer();
        let bob_pub = bob.to_peer();

        let (client_io, server_io) = duplex(4096);
        let cfg_a = HandshakeConfig::new(suite, &alice, &bob_pub);
        let cfg_b = HandshakeConfig::new(suite, &bob, &alice_pub);

        let (c_res, s_res) = tokio::join!(
            VallumStream::connect_deterministic(
                client_io,
                cfg_a,
                DeterministicInit::new(
                    NonZeroU32::new(1).expect("nz"),
                    vallum_protocol::Tai64n::from_unix(1_700_000_000, 0),
                    [0x77; 32],
                ),
            ),
            VallumStream::accept_deterministic(
                server_io,
                cfg_b,
                DeterministicAccept::new(NonZeroU32::new(2).expect("nz"), [0x88; 32]),
            ),
        );
        let mut client = c_res.expect("client");
        let mut server = s_res.expect("server");

        // Corrupt a packet sent over the raw inner stream.
        let mut bad_wire = client.channel_mut().seal(b"secret").expect("seal");
        let last = bad_wire.len() - 1;
        bad_wire[last] ^= 0xaa;
        let framed = vallum_protocol::carrier::stream::frame(&bad_wire).expect("frame");
        client
            .get_mut()
            .write_all(&framed)
            .await
            .expect("write raw");
        client.get_mut().flush().await.expect("flush raw");

        let err = server
            .recv_message()
            .await
            .expect_err("tampered frame must fail");
        assert_eq!(err.code(), "data.aead");

        // Partial frame length header followed by EOF reports UnexpectedEof.
        let (mut t1, r1) = duplex(64);
        t1.write_all(&[0x00]).await.expect("partial len");
        drop(t1);
        let err = VallumStream::identify(r1, &Suite::preferred(), &bob)
            .await
            .expect_err("truncated handshake frame must return UnexpectedEof");
        assert!(matches!(err, StreamError::UnexpectedEof));
        assert_eq!(err.code(), "stream.unexpected_eof");
    }
}
