// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Cross-check of `ratls_client::hpke` against another HPKE implementation
//! (Go's crypto/hpke), through a JSON file the other side wrote: open each of
//! its messages, check each public key, then seal a reply for it to open.
//! Ignored by default; run with
//! `HPKE_INTEROP=<file> cargo test --test hpke_interop -- --ignored`.

use ratls_client::hpke::{self, Kem};

#[test]
#[ignore]
fn interoperates_with_the_file_given() {
    let path = std::env::var("HPKE_INTEROP").expect("HPKE_INTEROP=<file>");
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut cases: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
    let h = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    for c in cases.iter_mut() {
        let kem = Kem::from_name(c["kem"].as_str().unwrap()).unwrap();
        let (sk, pk, info, aad) = (h(&c["sk"]), h(&c["pk"]), h(&c["info"]), h(&c["aad"]));
        assert_eq!(
            hpke::public_key(kem, &sk).unwrap(),
            pk,
            "{kem:?} public key"
        );
        let pt = hpke::open(kem, &sk, &h(&c["enc"]), &info, &aad, &h(&c["ct"])).unwrap();
        assert_eq!(pt, h(&c["pt"]), "{kem:?} plaintext");
        let reply = format!("hello from AWS-LC {}", c["kem"].as_str().unwrap());
        let (enc, ct) = hpke::seal(kem, &pk, &info, &aad, reply.as_bytes()).unwrap();
        c["their_enc"] = hex::encode(enc).into();
        c["their_ct"] = hex::encode(ct).into();
        println!("{kem:?}: opened Go's message and sealed a reply");
    }
    std::fs::write(&path, serde_json::to_string_pretty(&cases).unwrap()).unwrap();
}
