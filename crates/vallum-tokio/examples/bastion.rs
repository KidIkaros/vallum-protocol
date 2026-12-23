// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Post-RSA encrypted bastion / SSH-over-Vallum relay example built on `vallum-tokio`.
//!
//! Subcommands:
//!   keygen <suite_hex> <seed_file>
//!   pubkey <suite_hex> <seed_file>
//!   serve  <listen_addr> <upstream_addr> <server_seed_file> <authorized_peers_file>
//!   proxy  <remote_addr> <client_seed_file> <server_pub_file>
//!   probe  <remote_addr> <client_seed_file> <server_pub_file>
//!   bench

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use vallum_protocol::sans_io::core::handshake::{peer_hint, PEER_HINT_SIZE};
use vallum_protocol::{
    HandshakeConfig, Initiator, OsRng, PeerIdentity, Responder, StaticIdentity, Suite,
};
use vallum_tokio::VallumStream;

type BoxError = Box<dyn Error + Send + Sync>;

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("vallum-bastion: error: {err}");
        process::exit(1);
    }
}

async fn run() -> Result<(), BoxError> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return Err("missing subcommand".into());
    };

    match cmd.as_str() {
        "keygen" => {
            let suite_hex = next_arg(&mut args, "<suite_hex>")?;
            let seed_path = next_arg(&mut args, "<seed_file>")?;
            cmd_keygen(&suite_hex, Path::new(&seed_path))
        }
        "pubkey" => {
            let suite_hex = next_arg(&mut args, "<suite_hex>")?;
            let seed_path = next_arg(&mut args, "<seed_file>")?;
            cmd_pubkey(&suite_hex, Path::new(&seed_path))
        }
        "serve" => {
            let listen_addr = next_arg(&mut args, "<listen_addr>")?;
            let upstream_addr = next_arg(&mut args, "<upstream_addr>")?;
            let seed_path = next_arg(&mut args, "<server_seed_file>")?;
            let peers_path = next_arg(&mut args, "<authorized_peers_file>")?;
            cmd_serve(
                &listen_addr,
                &upstream_addr,
                Path::new(&seed_path),
                Path::new(&peers_path),
            )
            .await
        }
        "proxy" => {
            let remote_addr = next_arg(&mut args, "<remote_addr>")?;
            let seed_path = next_arg(&mut args, "<client_seed_file>")?;
            let pub_path = next_arg(&mut args, "<server_pub_file>")?;
            cmd_proxy(&remote_addr, Path::new(&seed_path), Path::new(&pub_path)).await
        }
        "probe" => {
            let remote_addr = next_arg(&mut args, "<remote_addr>")?;
            let seed_path = next_arg(&mut args, "<client_seed_file>")?;
            let pub_path = next_arg(&mut args, "<server_pub_file>")?;
            cmd_probe(&remote_addr, Path::new(&seed_path), Path::new(&pub_path)).await
        }
        "bench" => cmd_bench().await,
        _ => {
            print_usage();
            Err(format!("unknown subcommand `{cmd}`").into())
        }
    }
}

fn print_usage() {
    eprintln!(
        "usage:\n  \
         bastion keygen <suite_hex> <seed_file>\n  \
         bastion pubkey <suite_hex> <seed_file>\n  \
         bastion serve  <listen_addr> <upstream_addr> <server_seed_file> <authorized_peers_file>\n  \
         bastion proxy  <remote_addr> <client_seed_file> <server_pub_file>\n  \
         bastion probe  <remote_addr> <client_seed_file> <server_pub_file>\n  \
         bastion bench"
    );
}

fn next_arg(args: &mut impl Iterator<Item = String>, name: &str) -> Result<String, BoxError> {
    args.next()
        .ok_or_else(|| format!("missing argument {name}").into())
}

fn parse_suite(spec: &str) -> Result<Suite, BoxError> {
    let trimmed = spec
        .trim()
        .strip_prefix("0x")
        .or_else(|| spec.trim().strip_prefix("0X"))
        .unwrap_or(spec.trim());
    let id = u16::from_str_radix(trimmed, 16)
        .map_err(|err| format!("invalid suite hex `{spec}`: {err}"))?;
    Suite::from_id(id).map_err(|err| format!("unsupported suite 0x{id:04x}: {err}").into())
}

fn write_seed_file(path: &Path, seed: &[u8; 32]) -> Result<(), BoxError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    let hex = hex_encode(seed);
    writeln!(file, "{hex}")?;
    file.sync_all()?;
    Ok(())
}

fn read_seed_file(path: &Path) -> Result<[u8; 32], BoxError> {
    let text = fs::read_to_string(path)?;
    let bytes = hex_decode(text.trim()).ok_or("seed file must contain 64 hex characters")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "seed file must decode to exactly 32 bytes")?;
    Ok(seed)
}

fn read_server_pub(path: &Path) -> Result<(Suite, PeerIdentity), BoxError> {
    let text = fs::read_to_string(path)?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or("server public file contains no vallum1 public line")?;
    let (suite_id, peer) = PeerIdentity::from_public_line(line)?;
    if peer.signing().is_none() {
        return Err("server public identity must include a P3 signing key".into());
    }
    let suite = Suite::from_id(suite_id)?;
    Ok((suite, peer))
}

fn load_authorized_peers(
    path: &Path,
) -> Result<(Suite, HashMap<[u8; PEER_HINT_SIZE], PeerIdentity>), BoxError> {
    let text = fs::read_to_string(path)?;
    let mut selected_suite: Option<Suite> = None;
    let mut peers = HashMap::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (suite_id, peer) = PeerIdentity::from_public_line(line)
            .map_err(|err| format!("authorized_peers line {}: {err}", idx + 1))?;
        if peer.signing().is_none() {
            return Err(format!(
                "authorized_peers line {}: peer must include a P3 signing key",
                idx + 1
            )
            .into());
        }
        let suite = Suite::from_id(suite_id)?;
        match selected_suite {
            None => selected_suite = Some(suite),
            Some(prev) if prev.id() != suite.id() => {
                return Err(format!(
                    "authorized_peers line {}: mixed suites (expected 0x{:04x}, got 0x{:04x})",
                    idx + 1,
                    prev.id(),
                    suite.id()
                )
                .into());
            }
            Some(_) => {}
        }
        let hint = peer_hint(&suite, peer.kem());
        peers.insert(hint, peer);
    }

    let suite = selected_suite.ok_or("authorized_peers file has no enabled peer entries")?;
    Ok((suite, peers))
}

fn cmd_keygen(suite_hex: &str, seed_path: &Path) -> Result<(), BoxError> {
    let suite = parse_suite(suite_hex)?;
    let mut seed = OsRng::seed()?;
    write_seed_file(seed_path, &seed)?;
    let identity = StaticIdentity::generate_with_signing(&suite, &seed)?;
    seed.fill(0);
    println!("{}", identity.to_peer().to_public_line(suite.id()));
    Ok(())
}

fn cmd_pubkey(suite_hex: &str, seed_path: &Path) -> Result<(), BoxError> {
    let suite = parse_suite(suite_hex)?;
    let mut seed = read_seed_file(seed_path)?;
    let identity = StaticIdentity::generate_with_signing(&suite, &seed)?;
    seed.fill(0);
    println!("{}", identity.to_peer().to_public_line(suite.id()));
    Ok(())
}

async fn cmd_serve(
    listen_addr: &str,
    upstream_addr: &str,
    seed_path: &Path,
    peers_path: &Path,
) -> Result<(), BoxError> {
    let (suite, peers) = load_authorized_peers(peers_path)?;
    let mut seed = read_seed_file(seed_path)?;
    let local = Arc::new(StaticIdentity::generate_with_signing(&suite, &seed)?);
    seed.fill(0);

    let peers = Arc::new(peers);
    let upstream_addr: Arc<str> = Arc::from(upstream_addr);
    let listener = TcpListener::bind(listen_addr).await?;

    eprintln!(
        "vallum-bastion serving on {} -> {} (suite=0x{:04x}, authorized_peers={})",
        listener.local_addr()?,
        upstream_addr,
        suite.id(),
        peers.len()
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("vallum-bastion shutting down cleanly");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (tcp, remote) = accepted?;
                let local = Arc::clone(&local);
                let peers = Arc::clone(&peers);
                let upstream_addr = Arc::clone(&upstream_addr);
                tokio::spawn(async move {
                    if let Err(err) = handle_client(tcp, remote, suite, local, peers, &upstream_addr).await {
                        eprintln!("vallum-bastion [{remote}] rejected/closed: {err}");
                    }
                });
            }
        }
    }
}

async fn handle_client(
    tcp: TcpStream,
    remote: std::net::SocketAddr,
    suite: Suite,
    local: Arc<StaticIdentity>,
    peers: Arc<HashMap<[u8; PEER_HINT_SIZE], PeerIdentity>>,
    upstream_addr: &str,
) -> Result<(), BoxError> {
    let _ = tcp.set_nodelay(true);
    let pending = VallumStream::identify(tcp, &suite, &local).await?;
    if pending.info().suite_id() != suite.id() {
        return Err(format!(
            "suite mismatch: expected 0x{:04x}, got 0x{:04x}",
            suite.id(),
            pending.info().suite_id()
        )
        .into());
    }
    let hint = *pending.info().peer_hint();
    let Some(peer) = peers.get(&hint) else {
        return Err(format!("unknown peer_hint={}", hex_encode(&hint)).into());
    };

    let mut stream = pending
        .accept(HandshakeConfig::new(suite, &local, peer))
        .await?;
    let tr_prefix = hex_encode(&stream.channel().transcript()[..8]);
    eprintln!(
        "vallum-bastion [{remote}] authenticated suite=0x{:04x} peer_hint={} transcript={tr_prefix}",
        suite.id(),
        hex_encode(&hint)
    );

    let mut upstream = TcpStream::connect(upstream_addr).await?;
    let _ = upstream.set_nodelay(true);
    let (from_client, to_client) =
        tokio::io::copy_bidirectional_with_sizes(&mut stream, &mut upstream, 64 * 1024, 64 * 1024)
            .await?;
    eprintln!(
        "vallum-bastion [{remote}] closed transcript={tr_prefix} rx={from_client}B tx={to_client}B"
    );
    Ok(())
}

async fn cmd_proxy(remote_addr: &str, seed_path: &Path, pub_path: &Path) -> Result<(), BoxError> {
    let (suite, server_peer) = read_server_pub(pub_path)?;
    let mut seed = read_seed_file(seed_path)?;
    let local = StaticIdentity::generate_with_signing(&suite, &seed)?;
    seed.fill(0);

    let tcp = TcpStream::connect(remote_addr).await?;
    let _ = tcp.set_nodelay(true);
    let stream =
        VallumStream::connect(tcp, HandshakeConfig::new(suite, &local, &server_peer)).await?;
    let tr_prefix = hex_encode(&stream.channel().transcript()[..8]);
    eprintln!(
        "vallum-bastion connected suite=0x{:04x} transcript={tr_prefix}",
        suite.id()
    );

    let (v_read, mut v_write) = tokio::io::split(stream);
    let mut stdin = BufReader::with_capacity(64 * 1024, tokio::io::stdin());
    let mut v_read = BufReader::with_capacity(64 * 1024, v_read);
    let mut stdout = tokio::io::stdout();

    let to_remote = tokio::spawn(async move {
        let res = tokio::io::copy_buf(&mut stdin, &mut v_write).await;
        let _ = v_write.shutdown().await;
        res
    });

    let from_remote = tokio::io::copy_buf(&mut v_read, &mut stdout).await;
    let _ = stdout.flush().await;
    from_remote?;
    to_remote.abort();
    Ok(())
}

async fn cmd_probe(remote_addr: &str, seed_path: &Path, pub_path: &Path) -> Result<(), BoxError> {
    let (suite, server_peer) = read_server_pub(pub_path)?;
    let mut seed = read_seed_file(seed_path)?;
    let local = StaticIdentity::generate_with_signing(&suite, &seed)?;
    seed.fill(0);

    let started = Instant::now();
    let tcp = TcpStream::connect(remote_addr).await?;
    let _ = tcp.set_nodelay(true);
    let mut stream =
        VallumStream::connect(tcp, HandshakeConfig::new(suite, &local, &server_peer)).await?;
    let handshake_ms = started.elapsed().as_secs_f64() * 1000.0;
    let tr_prefix = hex_encode(&stream.channel().transcript()[..8]);

    let mut banner_buf = [0u8; 256];
    let n = stream.read(&mut banner_buf).await?;
    let banner = String::from_utf8_lossy(&banner_buf[..n]);
    println!(
        "suite=0x{:04x} handshake_ms={handshake_ms:.2} transcript={tr_prefix} banner={}",
        suite.id(),
        banner.trim()
    );
    stream.shutdown().await?;
    Ok(())
}

struct BenchRow {
    id: u16,
    total_ms: f64,
}

fn bench_suites(with_signing: bool) -> Result<HashMap<u16, f64>, BoxError> {
    const SUITES: [(u16, &str); 6] = [
        (0x0001, "X25519+sntrup761"),
        (0x0002, "X25519+ML-KEM-768"),
        (0x0003, "X25519+sntrup761+ML-KEM-768"),
        (0x0004, "X25519+sntrup761+HQC-128"),
        (0x0006, "X25519+sntrup761+HQC-128 dual-KDF"),
        (
            0x0007,
            "decaf448+sntrup761+HQC-128 dual-KDF (Ed448+Falcon-1024)",
        ),
    ];
    const ITERS: u32 = 5;

    let heading = if with_signing {
        "P3 Signed (KEM + Hybrid Signature)"
    } else {
        "KEM-Only (Static + Ephemeral KEM, no signatures)"
    };
    println!("\n=== {heading} ===");
    println!(
        "{:<6} {:<56} {:>8} {:>9} {:>9} {:>9} {:>9} {:>9} {:>20}",
        "Suite",
        "Name",
        "Keygen",
        "InitSt",
        "RespAc",
        "InitFn",
        "RespFn",
        "Total",
        "Wire (H1/H2/H3/Sum)"
    );

    let mut totals = HashMap::new();
    for (id, label) in SUITES {
        let Ok(suite) = Suite::from_id(id) else {
            println!("0x{id:04x} {label:<56} (feature not enabled)");
            continue;
        };

        let mut alice_seed = [0x11u8; 32];
        let mut bob_seed = [0x22u8; 32];
        let mut keygen_total = Duration::ZERO;
        let mut init_start_total = Duration::ZERO;
        let mut resp_accept_total = Duration::ZERO;
        let mut init_finish_total = Duration::ZERO;
        let mut resp_finish_total = Duration::ZERO;
        let mut wire_sizes = (0usize, 0usize, 0usize);

        // 1 warmup + ITERS measured iterations
        for iter in 0..=ITERS {
            let tag = u8::try_from(iter).unwrap_or(0);
            alice_seed[0] = tag.wrapping_add(1);
            bob_seed[0] = tag.wrapping_add(0x41);

            let t0 = Instant::now();
            let alice = if with_signing {
                StaticIdentity::generate_with_signing(&suite, &alice_seed)?
            } else {
                StaticIdentity::generate(&suite, &alice_seed)?
            };
            let keygen_dt = t0.elapsed();
            let bob = if with_signing {
                StaticIdentity::generate_with_signing(&suite, &bob_seed)?
            } else {
                StaticIdentity::generate(&suite, &bob_seed)?
            };
            let alice_pub = alice.to_peer();
            let bob_pub = bob.to_peer();

            let t1 = Instant::now();
            let (init, h1) = Initiator::start(HandshakeConfig::new(suite, &alice, &bob_pub))?;
            let init_start_dt = t1.elapsed();

            let t2 = Instant::now();
            let info = Responder::identify(&suite, &bob, &h1)?;
            let (resp, h2) =
                Responder::accept_identified(HandshakeConfig::new(suite, &bob, &alice_pub), &info)?;
            let resp_accept_dt = t2.elapsed();

            let t3 = Instant::now();
            let (alice_chan, h3) = init.finish(&h2)?;
            let init_finish_dt = t3.elapsed();

            let t4 = Instant::now();
            let bob_chan = resp.finish(&h3)?;
            let resp_finish_dt = t4.elapsed();

            if alice_chan.transcript() != bob_chan.transcript() {
                return Err(format!("transcript mismatch on suite 0x{id:04x}").into());
            }

            wire_sizes = (h1.len(), h2.len(), h3.len());
            if iter > 0 {
                keygen_total += keygen_dt;
                init_start_total += init_start_dt;
                resp_accept_total += resp_accept_dt;
                init_finish_total += init_finish_dt;
                resp_finish_total += resp_finish_dt;
            }
        }

        let avg_ms = |d: Duration| d.as_secs_f64() * 1000.0 / f64::from(ITERS);
        let kg = avg_ms(keygen_total);
        let is = avg_ms(init_start_total);
        let ra = avg_ms(resp_accept_total);
        let ifn = avg_ms(init_finish_total);
        let rfn = avg_ms(resp_finish_total);
        let row = BenchRow {
            id,
            total_ms: is + ra + ifn + rfn,
        };
        let wire_sum = wire_sizes.0 + wire_sizes.1 + wire_sizes.2;

        println!(
            "0x{:04x} {label:<56} {kg:>6.2}ms {is:>7.2}ms {ra:>7.2}ms {ifn:>7.2}ms {rfn:>7.2}ms {:>7.2}ms {:>4}/{:>5}/{:>4}/{:>5}B",
            row.id, row.total_ms, wire_sizes.0, wire_sizes.1, wire_sizes.2, wire_sum
        );
        totals.insert(row.id, row.total_ms);
    }

    Ok(totals)
}

async fn cmd_bench() -> Result<(), BoxError> {
    let p3 = bench_suites(true)?;
    let kem = bench_suites(false)?;

    println!("\n=== Per-Leg Cost Attribution (ms) ===");
    let delta = |map: &HashMap<u16, f64>, a: u16, b: u16| -> Option<f64> {
        Some(map.get(&a)? - map.get(&b)?)
    };
    if let Some(v) = delta(&kem, 0x0004, 0x0001) {
        println!("HQC-128 leg (0x0004 - 0x0001 KEM-only):               {v:+7.2} ms");
    }
    if let Some(v) = delta(&kem, 0x0003, 0x0002) {
        println!("sntrup761 leg (0x0003 - 0x0002 KEM-only):             {v:+7.2} ms");
    }
    if let Some(v) = delta(&kem, 0x0007, 0x0006) {
        println!("decaf448 vs X25519 (0x0007 - 0x0006 KEM-only):        {v:+7.2} ms");
    }
    if let Some(v) = delta(&p3, 0x0007, 0x0006) {
        println!("decaf448 + Ed448 vs 0x0006 (0x0007 - 0x0006 P3):       {v:+7.2} ms");
    }
    if let Some(v) = delta(&kem, 0x0006, 0x0004) {
        println!("dual-KDF vs single-KDF (0x0006 - 0x0004 KEM-only):    {v:+7.2} ms");
    }
    if let (Some(a), Some(b)) = (p3.get(&0x0006), kem.get(&0x0006)) {
        println!(
            "Ed25519+Falcon-1024 P3 overhead (0x0006 P3 - KEM):    {:>+7.2} ms",
            a - b
        );
    }
    if let (Some(a), Some(b)) = (p3.get(&0x0007), kem.get(&0x0007)) {
        println!(
            "Ed448+Falcon-1024 P3 overhead (0x0007 P3 - KEM):      {:>+7.2} ms",
            a - b
        );
    }

    // 32 MiB local TCP loopback bulk transfer on Suite 0x0007
    let suite = Suite::from_id(0x0007)?;
    let alice = StaticIdentity::generate_with_signing(&suite, &[0x31u8; 32])?;
    let bob = StaticIdentity::generate_with_signing(&suite, &[0x42u8; 32])?;
    let alice_pub = alice.to_peer();
    let bob_pub = bob.to_peer();

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let total_bytes_u32: u32 = 32 * 1024 * 1024;
    let total_bytes = total_bytes_u32 as usize;
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let mut server =
            VallumStream::accept(tcp, HandshakeConfig::new(suite, &bob, &alice_pub)).await?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        loop {
            let n = server.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            received += n;
        }
        Ok::<usize, BoxError>(received)
    });

    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let mut client =
        VallumStream::connect(tcp, HandshakeConfig::new(suite, &alice, &bob_pub)).await?;

    let chunk = vec![0x5Au8; 64 * 1024];
    let t_tx = Instant::now();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let to_send = remaining.min(chunk.len());
        client.write_all(&chunk[..to_send]).await?;
        remaining -= to_send;
    }
    client.shutdown().await?;
    let received = server_task.await??;
    let dt = t_tx.elapsed();
    if received != total_bytes {
        return Err(format!("loopback short read: {received} != {total_bytes}").into());
    }
    let mib_s = (f64::from(total_bytes_u32) / (1024.0 * 1024.0)) / dt.as_secs_f64();
    println!(
        "\nLoopback 32 MiB VallumStream (Suite 0x0007 ChaCha20-BLAKE3): {:.3}s ({mib_s:.2} MiB/s)",
        dt.as_secs_f64()
    );
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
