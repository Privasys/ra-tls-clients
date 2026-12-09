// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The Rust side of the X-Wing interoperability check with Go's crypto/hpke
//! (tests/go-interop, run in CI): open what Go sealed to the profile vector's
//! key, then seal a reply for Go to open. Ignored by default; CI runs it with
//! `GO_SEALED=<in.hex> RUST_REPLY=<out.hex> cargo test --locked --test
//! xwing_interop -- --ignored`.

use ratls_client::xwing;

const VECTOR: &str = include_str!("vectors/hpke-profile-vectors.json");

#[test]
#[ignore]
fn opens_go_and_seals_for_go() {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let sk = hex::decode(v["recipient_private_key_hex"].as_str().unwrap()).unwrap();
    let pk = xwing::public_key(&sk).unwrap();
    let info = v["info_utf8"].as_str().unwrap().as_bytes();
    let aad = v["aad_utf8"].as_str().unwrap().as_bytes();

    let go = std::fs::read_to_string(std::env::var("GO_SEALED").expect("GO_SEALED")).unwrap();
    let pt = xwing::open(&sk, &hex::decode(go.trim()).unwrap(), info, aad).unwrap();
    assert_eq!(pt, b"sealed by Go crypto/hpke");

    let reply = xwing::seal(&pk, info, aad, b"sealed by ratls_client::xwing").unwrap();
    std::fs::write(
        std::env::var("RUST_REPLY").expect("RUST_REPLY"),
        hex::encode(reply),
    )
    .unwrap();
    println!("opened Go's seal and sealed a reply");
}
