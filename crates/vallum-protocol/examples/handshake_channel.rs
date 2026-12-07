// SPDX-License-Identifier: Apache-2.0

//! Minimal 3-message hybrid post-quantum handshake and encrypted message exchange.

use vallum_protocol::{Identity, Initiator, Responder, Suite};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let suite = Suite::preferred();
    let alice = Identity::generate(&suite)?;
    let bob = Identity::generate(&suite)?;

    // 1. Initiator -> Responder: InitHello
    let (initiator, init_hello) = Initiator::start(suite, &alice, &bob.public())?;
    // 2. Responder -> Initiator: RespHello
    let (responder, resp_hello) = Responder::accept(suite, &bob, &alice.public(), &init_hello)?;
    // 3. Initiator -> Responder: InitConf + establishes Initiator Channel
    let (mut alice_channel, init_conf) = initiator.finish(&alice, &resp_hello)?;
    // 4. Responder establishes matching Channel
    let mut bob_channel = responder.finish(&init_conf)?;

    let sealed = alice_channel.seal(b"hello over post-quantum Vallum")?;
    let opened = bob_channel.open(&sealed)?;
    println!(
        "suite={suite} wire_bytes={} opened={:?}",
        sealed.len(),
        String::from_utf8_lossy(&opened)
    );
    Ok(())
}
