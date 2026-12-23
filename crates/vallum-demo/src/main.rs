// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! `vallum-demo` — the reference host and live showcase for the Vallum protocol.
//!
//! One binary, four roles:
//!
//! ```text
//! vallum-demo serve     blind rendezvous mailbox (self-hostable infrastructure)
//! vallum-demo offer     create a pairing offer, validate a direct path, tunnel
//! vallum-demo join      answer a pairing offer by phrase
//! vallum-demo loopback  both peers in one process over real loopback UDP
//! ```
//!
//! Everything composes the public sans-IO APIs exactly the way a downstream
//! integrator would: real UDP sockets, real monotonic time, OS randomness, and
//! no shortcuts through library internals.

use std::net::SocketAddr;
use std::process::ExitCode;

mod loopback;
mod mux;
mod pairing;
mod peer;
mod server;

/// One demo failure line. Deliberately flat: a demo prints problems, it does
/// not structure them for machines.
#[derive(Debug)]
pub struct DemoError(String);

impl DemoError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl std::fmt::Display for DemoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DemoError {}

const USAGE: &str = "\
vallum-demo — Vallum protocol live showcase

USAGE:
  vallum-demo serve [--bind <addr>]
  vallum-demo offer --rendezvous <addr> [options]
  vallum-demo join  --rendezvous <addr> --phrase <num>-<word>-<word> [options]
  vallum-demo offer|join --lan [options]
  vallum-demo offer|join --copy-paste [options]
  vallum-demo loopback [--lan] [options]

OPTIONS:
  --bind <addr>        local UDP socket to bind (default: the host's primary
                       interface address, ephemeral port)
  --advertise <addr>   candidate address advertised to the peer
                       (default: the bind address)
  --lan                zero-server direct same-LAN pairing (multicast M1, direct M2/M3)
  --copy-paste         carry pairing messages manually instead of rendezvous
  --strict-egress      probe only plausibly global peer candidates, dropping
                       RFC1918/CGNAT/ULA scopes (internet-facing posture, ADR-0070)
  --rebind-ms <ms>     rebind the UDP socket this many ms after the tunnel
                       is established, demonstrating validated roaming
  --bench-ms <ms>      give up entirely after this many ms (default 60000)

EXAMPLES:
  vallum-demo serve --bind 0.0.0.0:39199
  vallum-demo offer --rendezvous 203.0.113.10:39199 --advertise 198.51.100.7:51820
  vallum-demo join --rendezvous 203.0.113.10:39199 --phrase 71-globe-atlas
  vallum-demo offer --lan
  vallum-demo join --lan --phrase 71-globe-atlas
  vallum-demo loopback --rebind-ms 4000
";

struct Args {
    command: String,
    bind: Option<SocketAddr>,
    advertise: Option<SocketAddr>,
    rendezvous: Option<SocketAddr>,
    phrase: Option<String>,
    lan: bool,
    copy_paste: bool,
    strict_egress: bool,
    rebind_ms: Option<u64>,
    bench_ms: u64,
}

fn parse_args() -> Result<Args, DemoError> {
    let mut argv = std::env::args().skip(1);
    let Some(command) = argv.next() else {
        return Err(DemoError::new(USAGE));
    };
    if command == "--help" || command == "-h" || command == "help" {
        print!("{USAGE}");
        std::process::exit(0);
    }
    let mut args = Args {
        command,
        bind: None,
        advertise: None,
        rendezvous: None,
        phrase: None,
        lan: false,
        copy_paste: false,
        strict_egress: false,
        rebind_ms: None,
        bench_ms: 60_000,
    };
    let mut rest: Vec<String> = argv.collect();
    if rest.iter().any(|a| a == "--lan") {
        args.lan = true;
        rest.retain(|a| a != "--lan");
    }
    if rest.iter().any(|a| a == "--copy-paste") {
        args.copy_paste = true;
        rest.retain(|a| a != "--copy-paste");
    }
    if rest.iter().any(|a| a == "--strict-egress") {
        args.strict_egress = true;
        rest.retain(|a| a != "--strict-egress");
    }
    let mut index = 0;
    while index < rest.len() {
        let flag = &rest[index];
        let value = rest.get(index + 1).cloned();
        let need = |name: &str| -> Result<String, DemoError> {
            value
                .clone()
                .ok_or_else(|| DemoError::new(format!("{name} needs a value")))
        };
        match flag.as_str() {
            "--bind" => {
                args.bind = Some(parse_addr(&need(flag)?)?);
                index += 2;
            }
            "--advertise" => {
                args.advertise = Some(parse_addr(&need(flag)?)?);
                index += 2;
            }
            "--rendezvous" => {
                args.rendezvous = Some(parse_addr(&need(flag)?)?);
                index += 2;
            }
            "--phrase" => {
                args.phrase = Some(need(flag)?);
                index += 2;
            }
            "--rebind-ms" => {
                args.rebind_ms = Some(parse_u64(&need(flag)?, flag)?);
                index += 2;
            }
            "--bench-ms" => {
                args.bench_ms = parse_u64(&need(flag)?, flag)?;
                index += 2;
            }
            other => return Err(DemoError::new(format!("unknown flag {other}\n{USAGE}"))),
        }
    }
    Ok(args)
}

fn parse_addr(text: &str) -> Result<SocketAddr, DemoError> {
    text.parse()
        .map_err(|_| DemoError::new(format!("invalid socket address: {text}")))
}

fn parse_u64(text: &str, flag: &str) -> Result<u64, DemoError> {
    text.parse()
        .map_err(|_| DemoError::new(format!("invalid number for {flag}: {text}")))
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let result = match args.command.as_str() {
        "serve" => {
            let bind = args
                .bind
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 39199)));
            server::serve(bind)
        }
        "offer" => peer::run(peer::PeerRole::Offer, peer::PeerOptions::from_args(&args)),
        "join" => peer::run(peer::PeerRole::Join, peer::PeerOptions::from_args(&args)),
        "loopback" => loopback::run(&args),
        other => Err(DemoError::new(format!("unknown command {other}\n{USAGE}"))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("demo failed: {err}");
            ExitCode::FAILURE
        }
    }
}
