// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! End-to-end tests for the pluggable [`Frame0Authenticator`] /
//! [`SessionLiveness`] hook and CLI shutdown/EOF behavior.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use vallum_bastion::auth::{LiveAuthorizer, PeerAuthorizer};
use vallum_bastion::frame0::{
    BoxFuture, Frame0Authenticator, Frame0Error, Frame0Stream, SessionLiveness,
};
use vallum_bastion::server::{serve_on_listener, Clock, ServeConfig};
use vallum_bastion::transport::{AuthenticatedSession, BastionStream, ConnectOptions};
use vallum_bastion::vault::derive_identity;
use vallum_bastion::{hex_encode, Suite};
use vallum_protocol::HandshakeConfig;

const FRAME0_MAGIC: &[u8; 4] = b"TST0";

#[derive(Debug)]
struct MockGuard {
    revoked: Arc<AtomicBool>,
    interval: Option<Duration>,
    summary: String,
}

impl SessionLiveness for MockGuard {
    fn summary(&self) -> Option<String> {
        Some(self.summary.clone())
    }

    fn liveness_interval(&self) -> Option<Duration> {
        self.interval
    }

    fn check_liveness(&self, _now_unix: u64) -> Result<(), Frame0Error> {
        if self.revoked.load(Ordering::Acquire) {
            return Err("mock Frame-0 session revoked".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
struct TranscriptFrame0Auth {
    revoked: Arc<AtomicBool>,
    interval: Option<Duration>,
}

impl Frame0Authenticator for TranscriptFrame0Auth {
    fn authenticate<'a>(
        &'a self,
        stream: &'a mut dyn Frame0Stream,
        session: &'a AuthenticatedSession,
        _now_unix: u64,
    ) -> BoxFuture<'a, Result<Box<dyn SessionLiveness>, Frame0Error>> {
        let revoked = Arc::clone(&self.revoked);
        let interval = self.interval;
        Box::pin(async move {
            let mut buf = [0u8; 36];
            stream.read_exact(&mut buf).await?;
            if &buf[..4] != FRAME0_MAGIC {
                let _ = stream.write_all(b"ERR").await;
                return Err("bad Frame-0 magic".into());
            }
            if buf[4..36] != session.transcript {
                let _ = stream.write_all(b"ERR").await;
                return Err("Frame-0 transcript binding mismatch".into());
            }
            stream.write_all(b"OK!").await?;
            Ok(Box::new(MockGuard {
                revoked,
                interval,
                summary: format!("mock-transcript={}", hex_encode(&session.transcript[..4])),
            }) as Box<dyn SessionLiveness>)
        })
    }
}

async fn spawn_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

struct TestBastion {
    addr: SocketAddr,
    suite: Suite,
    server_id: Arc<vallum_protocol::StaticIdentity>,
    client_id: vallum_protocol::StaticIdentity,
    stop: oneshot::Sender<()>,
    handle: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn spawn_bastion(
    frame0: Arc<dyn Frame0Authenticator>,
    handshake_timeout: Duration,
) -> TestBastion {
    let echo_addr = spawn_echo_upstream().await;
    let suite = Suite::from_id(0x0007).expect("suite 0x0007");
    let server_id = Arc::new(derive_identity(&suite, &[0x11u8; 32], false).expect("server id"));
    let client_id = derive_identity(&suite, &[0x22u8; 32], false).expect("client id");
    let client_line = client_id.to_peer().to_public_line(suite.id());

    let mut authorizer = PeerAuthorizer::new(suite);
    authorizer
        .add_pinned_line("test-client", &client_line)
        .expect("pin client");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind bastion");
    let addr = listener.local_addr().expect("bastion addr");
    let (stop, rx_stop) = oneshot::channel::<()>();

    let cfg = ServeConfig {
        upstream_addr: echo_addr.to_string(),
        suite,
        local: Arc::clone(&server_id),
        authorizer: LiveAuthorizer::from(authorizer),
        clock: Clock::system(),
        handshake_timeout,
        max_pending_handshakes: 8,
        max_connections: 16,
        require_mac1: true,
        frame0: Some(frame0),
    };
    let handle = tokio::spawn(async move {
        serve_on_listener(listener, cfg, async {
            let _ = rx_stop.await;
        })
        .await
    });

    TestBastion {
        addr,
        suite,
        server_id,
        client_id,
        stop,
        handle,
    }
}

impl TestBastion {
    async fn connect(&self) -> BastionStream<TcpStream> {
        let tcp = TcpStream::connect(self.addr).await.expect("tcp connect");
        BastionStream::connect(
            tcp,
            self.suite,
            HandshakeConfig::new(self.suite, &self.client_id, &self.server_id.to_peer()),
            &ConnectOptions::default(),
        )
        .await
        .expect("vallum handshake")
    }

    async fn shutdown(self) {
        let _ = self.stop.send(());
        let _ = self.handle.await;
    }
}

#[tokio::test]
async fn frame0_hook_binds_transcript_and_relays_echo() {
    let revoked = Arc::new(AtomicBool::new(false));
    let auth = Arc::new(TranscriptFrame0Auth {
        revoked: Arc::clone(&revoked),
        interval: None,
    });
    let bastion = spawn_bastion(auth, Duration::from_secs(5)).await;

    let mut stream = bastion.connect().await;
    let transcript = *stream.channel().transcript();
    let mut frame = [0u8; 36];
    frame[..4].copy_from_slice(FRAME0_MAGIC);
    frame[4..36].copy_from_slice(&transcript);
    stream.write_all(&frame).await.expect("write frame0");
    let mut reply = [0u8; 3];
    stream
        .read_exact(&mut reply)
        .await
        .expect("read frame0 ack");
    assert_eq!(&reply, b"OK!");

    let msg = b"hello-generic-frame0";
    stream.write_all(msg).await.expect("write payload");
    let mut echoed = vec![0u8; msg.len()];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, msg);

    stream.shutdown().await.expect("shutdown");
    bastion.shutdown().await;
}

#[tokio::test]
async fn frame0_hook_rejection_blocks_upstream_and_probe_fails_nonzero() {
    let revoked = Arc::new(AtomicBool::new(false));
    let auth = Arc::new(TranscriptFrame0Auth {
        revoked,
        interval: None,
    });
    let bastion = spawn_bastion(auth, Duration::from_secs(2)).await;

    // 1. Wrong transcript binding is rejected before upstream connects.
    let mut stream = bastion.connect().await;
    let mut bad_frame = [0u8; 36];
    bad_frame[..4].copy_from_slice(FRAME0_MAGIC);
    bad_frame[4..36].fill(0xAA);
    stream
        .write_all(&bad_frame)
        .await
        .expect("write bad frame0");
    let mut reply = [0u8; 3];
    stream.read_exact(&mut reply).await.expect("read err ack");
    assert_eq!(&reply, b"ERR");
    drop(stream);

    // 2. Compiled `vallum-bastion probe` without Frame-0 hits EOF and exits non-zero.
    let dir =
        std::env::temp_dir().join(format!("vallum-bastion-proto-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let server_pub = dir.join("server.pub");
    let client_seed = dir.join("client.seed");
    std::fs::write(
        &server_pub,
        format!(
            "{}\n",
            bastion
                .server_id
                .to_peer()
                .to_public_line(bastion.suite.id())
        ),
    )
    .expect("write server.pub");
    std::fs::write(&client_seed, format!("{}\n", hex_encode(&[0x22u8; 32])))
        .expect("write client.seed");

    let bin = env!("CARGO_BIN_EXE_vallum-bastion").to_owned();
    let remote = bastion.addr.to_string();
    let sp = server_pub.to_str().expect("server_pub").to_owned();
    let cs = client_seed.to_str().expect("client_seed").to_owned();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "probe",
                "--remote",
                &remote,
                "--server-pub",
                &sp,
                "--key",
                &cs,
            ])
            .output()
    })
    .await
    .expect("join probe")
    .expect("run probe");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "expected non-zero exit on empty EOF, got {:?} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        stderr
    );
    assert!(
        stderr.contains("remote closed stream before sending upstream banner"),
        "unexpected stderr: {stderr}"
    );

    bastion.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug)]
struct AutoAcceptRevocableAuth {
    revoked: Arc<AtomicBool>,
    interval: Duration,
}

impl Frame0Authenticator for AutoAcceptRevocableAuth {
    fn authenticate<'a>(
        &'a self,
        _stream: &'a mut dyn Frame0Stream,
        session: &'a AuthenticatedSession,
        _now_unix: u64,
    ) -> BoxFuture<'a, Result<Box<dyn SessionLiveness>, Frame0Error>> {
        let revoked = Arc::clone(&self.revoked);
        let interval = self.interval;
        Box::pin(async move {
            Ok(Box::new(MockGuard {
                revoked,
                interval: Some(interval),
                summary: format!("revocable={}", hex_encode(&session.transcript[..4])),
            }) as Box<dyn SessionLiveness>)
        })
    }
}

#[tokio::test]
async fn frame0_liveness_cutoff_closes_active_tunnel_and_proxy_exits_with_open_stdin() {
    let revoked = Arc::new(AtomicBool::new(false));
    let auth = Arc::new(AutoAcceptRevocableAuth {
        revoked: Arc::clone(&revoked),
        interval: Duration::from_millis(50),
    });
    let bastion = spawn_bastion(auth, Duration::from_secs(5)).await;

    let dir =
        std::env::temp_dir().join(format!("vallum-bastion-proto-proxy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let server_pub = dir.join("server.pub");
    let client_seed = dir.join("client.seed");
    std::fs::write(
        &server_pub,
        format!(
            "{}\n",
            bastion
                .server_id
                .to_peer()
                .to_public_line(bastion.suite.id())
        ),
    )
    .expect("write server.pub");
    std::fs::write(&client_seed, format!("{}\n", hex_encode(&[0x22u8; 32])))
        .expect("write client.seed");

    let bin = env!("CARGO_BIN_EXE_vallum-bastion");
    let mut child = Command::new(bin)
        .args([
            "proxy",
            "--remote",
            &bastion.addr.to_string(),
            "--server-pub",
            server_pub.to_str().expect("server_pub"),
            "--key",
            client_seed.to_str().expect("client_seed"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");

    let mut child_stdin = child.stdin.take().expect("stdin");
    let child_stdout = child.stdout.take().expect("stdout");
    let (child_stdin, line) = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(child_stdout);
        child_stdin.write_all(b"ping\n").expect("write ping");
        child_stdin.flush().expect("flush ping");
        let mut buf = String::new();
        reader.read_line(&mut buf).expect("read ping");
        (child_stdin, buf)
    })
    .await
    .expect("join echo");
    assert_eq!(line, "ping\n");

    // Flip live revocation while stdin stays open (matching OpenSSH ProxyCommand).
    revoked.store(true, Ordering::Release);

    let status = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || {
            let _keep_open = child_stdin;
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if let Some(st) = child.try_wait().expect("try_wait") {
                    return st;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    panic!("proxy hung after live Frame-0 revocation with open stdin");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }),
    )
    .await
    .expect("proxy wait timeout")
    .expect("join wait");
    assert!(
        status.success(),
        "expected clean exit after remote cutoff, got {status:?}"
    );

    bastion.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
