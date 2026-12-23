// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0

//! Loopback mode: both peers in one process, still over real UDP sockets.
//!
//! Nothing is faked or short-circuited — the peers pair through a real
//! rendezvous server thread, validate over real loopback datagrams, and roam
//! for real. That is what makes this mode a regression test as well as a
//! demo: if composition breaks, loopback breaks.

use std::net::{SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

use vallum_protocol::reach::generate_phrase;
use vallum_protocol::OsRng;

use crate::peer::{self, PeerRole};
use crate::server;
use crate::Args;
use crate::DemoError;

/// Run the single-process showcase.
pub fn run(args: &Args) -> Result<(), DemoError> {
    let rendezvous = if args.lan {
        println!("loopback: zero-server direct LAN pairing mode (no rendezvous server)");
        None
    } else {
        // Rendezvous on an ephemeral loopback port.
        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|err| DemoError::new(format!("cannot bind loopback rendezvous: {err}")))?;
        let addr = socket
            .local_addr()
            .map_err(|err| DemoError::new(format!("cannot read rendezvous address: {err}")))?;
        thread::spawn(move || {
            let _ = server::serve_socket(socket);
        });
        thread::sleep(Duration::from_millis(100));
        println!("loopback rendezvous on {addr}");
        Some(addr)
    };

    // One pre-shared phrase for both sides: loopback is the automated mode,
    // so the out-of-band step is satisfied by construction.
    let mut rng = OsRng::new();
    let phrase = generate_phrase(&mut rng).to_string();
    println!("loopback pairing phrase: {phrase}");

    let rebind_ms = args.rebind_ms.or(Some(3_000));
    let bench_ms = args.bench_ms;

    let mut offer_opts = peer::PeerOptions::from_args(args);
    offer_opts.rendezvous = rendezvous;
    offer_opts.phrase = Some(phrase.clone());
    offer_opts.label = "offer".to_string();
    offer_opts.auto_confirm = true;
    offer_opts.expect_roaming = rebind_ms.is_some();
    offer_opts.auto_exit = true;
    offer_opts.rebind_ms = None;
    offer_opts.bench_ms = bench_ms;

    let mut join_opts = peer::PeerOptions::from_args(args);
    join_opts.rendezvous = rendezvous;
    join_opts.phrase = Some(phrase);
    join_opts.label = "join".to_string();
    join_opts.auto_confirm = true;
    join_opts.expect_roaming = false;
    join_opts.auto_exit = true;
    join_opts.rebind_ms = rebind_ms;
    join_opts.bench_ms = bench_ms;

    println!(
        "loopback: the joiner will rebind its socket {}ms after establishment",
        rebind_ms.unwrap_or(0)
    );

    let offer_thread = thread::spawn(move || peer::run(PeerRole::Offer, offer_opts));
    let join_thread = thread::spawn(move || peer::run(PeerRole::Join, join_opts));

    let offer_result = offer_thread
        .join()
        .map_err(|_| DemoError::new("offer peer panicked"))?;
    let join_result = join_thread
        .join()
        .map_err(|_| DemoError::new("join peer panicked"))?;

    match (offer_result, join_result) {
        (Ok(()), Ok(())) => {
            println!("loopback demo successful: pairing, direct-path validation, tunnel transport, and validated roaming all demonstrated");
            Ok(())
        }
        (Err(offer_err), Err(join_err)) => Err(DemoError::new(format!(
            "both peers failed; offer: {offer_err}; join: {join_err}"
        ))),
        (Err(err), Ok(())) => Err(DemoError::new(format!("offer side failed: {err}"))),
        (Ok(()), Err(err)) => Err(DemoError::new(format!("join side failed: {err}"))),
    }
}
