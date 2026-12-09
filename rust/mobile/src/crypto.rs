// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The wallet's cryptography from AWS-LC, behind one C function.
//!
//! `ratls_crypto` takes a JSON request `{"op": ..., ...}` with every byte
//! string in lowercase hex, and returns JSON: `{"ok": {...}}` or
//! `{"error": "..."}`. One entry point keeps the Swift, Kotlin and JNI glue to
//! a few lines; each operation is here, on the library's own API.
//!
//! Operations:
//! - `random` `{len}` → `{bytes}` (at most 1 MiB)
//! - `hpke_generate` `{kem}` → `{sk, pk}`
//! - `hpke_public_key` `{kem, sk}` → `{pk}`
//! - `hpke_seal` `{kem, pk, info, aad, pt}` → `{enc, ct}`
//! - `hpke_open` `{kem, sk, enc, info, aad, ct}` → `{pt}`
//!
//! `kem` is "x25519" (DHKEM X25519, HKDF-SHA256) or "mlkem768" (ML-KEM-768);
//! HPKE is base mode with HKDF-SHA256 and AES-256-GCM (ratls_client::hpke).

use std::os::raw::c_char;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ratls_client::hpke::{self, Kem};
use serde_json::{json, Value};

const MAX_RANDOM: usize = 1 << 20;

fn bytes(req: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = req[name]
        .as_str()
        .ok_or_else(|| format!("{name} (hex) required"))?;
    hex::decode(s).map_err(|_| format!("{name} is not hex"))
}

fn kem(req: &Value) -> Result<Kem, String> {
    let name = req["kem"].as_str().ok_or("kem required")?;
    Kem::from_name(name).ok_or_else(|| format!("unknown kem {name:?}"))
}

/// Run one request. Public for the tests.
pub fn call(request: &str) -> Value {
    let run = || -> Result<Value, String> {
        let req: Value =
            serde_json::from_str(request).map_err(|_| "request is not JSON".to_string())?;
        let op = req["op"].as_str().ok_or("op required")?;
        match op {
            "random" => {
                let len = req["len"].as_u64().ok_or("len required")? as usize;
                if len > MAX_RANDOM {
                    return Err("len too large".into());
                }
                let mut out = vec![0u8; len];
                SystemRandom::new()
                    .fill(&mut out)
                    .map_err(|_| "random failed".to_string())?;
                Ok(json!({ "bytes": hex::encode(out) }))
            }
            "hpke_generate" => {
                let (sk, pk) = hpke::generate(kem(&req)?).map_err(|e| e.to_string())?;
                Ok(json!({ "sk": hex::encode(sk), "pk": hex::encode(pk) }))
            }
            "hpke_public_key" => {
                let pk =
                    hpke::public_key(kem(&req)?, &bytes(&req, "sk")?).map_err(|e| e.to_string())?;
                Ok(json!({ "pk": hex::encode(pk) }))
            }
            "hpke_seal" => {
                let (enc, ct) = hpke::seal(
                    kem(&req)?,
                    &bytes(&req, "pk")?,
                    &bytes(&req, "info")?,
                    &bytes(&req, "aad")?,
                    &bytes(&req, "pt")?,
                )
                .map_err(|e| e.to_string())?;
                Ok(json!({ "enc": hex::encode(enc), "ct": hex::encode(ct) }))
            }
            "hpke_open" => {
                let pt = hpke::open(
                    kem(&req)?,
                    &bytes(&req, "sk")?,
                    &bytes(&req, "enc")?,
                    &bytes(&req, "info")?,
                    &bytes(&req, "aad")?,
                    &bytes(&req, "ct")?,
                )
                .map_err(|e| e.to_string())?;
                Ok(json!({ "pt": hex::encode(pt) }))
            }
            other => Err(format!("unknown op {other:?}")),
        }
    };
    match run() {
        Ok(v) => json!({ "ok": v }),
        Err(e) => json!({ "error": e }),
    }
}

/// Run one cryptographic request (see the module comment). Returns a JSON
/// string to free with `ratls_free_string`.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated C string or null.
#[no_mangle]
pub unsafe extern "C" fn ratls_crypto(request_json: *const c_char) -> *mut c_char {
    let out = match crate::read_c_str(request_json) {
        Ok(s) => call(&s),
        Err(e) => json!({ "error": e }),
    };
    crate::to_c_string(&out.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(v: Value) -> Value {
        assert!(v.get("error").is_none(), "{v}");
        v["ok"].clone()
    }

    #[test]
    fn hpke_through_the_request_form() {
        for kem in ["x25519", "mlkem768"] {
            let keys = ok(call(
                &json!({"op": "hpke_generate", "kem": kem}).to_string(),
            ));
            let pk = ok(call(
                &json!({"op": "hpke_public_key", "kem": kem, "sk": keys["sk"]}).to_string(),
            ));
            assert_eq!(pk["pk"], keys["pk"]);
            let sealed = ok(call(
                &json!({"op": "hpke_seal", "kem": kem, "pk": keys["pk"], "info": "69", "aad": "", "pt": "6869"}).to_string(),
            ));
            let opened = ok(call(
                &json!({"op": "hpke_open", "kem": kem, "sk": keys["sk"], "enc": sealed["enc"], "info": "69", "aad": "", "ct": sealed["ct"]})
                    .to_string(),
            ));
            assert_eq!(opened["pt"], "6869");
        }
    }

    #[test]
    fn refusals_are_errors_not_panics() {
        for bad in [
            "not json",
            r#"{"op":"nope"}"#,
            r#"{"op":"random"}"#,
            r#"{"op":"random","len":2000000}"#,
            r#"{"op":"hpke_generate","kem":"x448"}"#,
            r#"{"op":"hpke_public_key","kem":"x25519","sk":"zz"}"#,
            r#"{"op":"hpke_open","kem":"mlkem768","sk":"00","enc":"00","info":"","aad":"","ct":"00"}"#,
        ] {
            assert!(call(bad).get("error").is_some(), "{bad}");
        }
        let r = ok(call(r#"{"op":"random","len":32}"#));
        assert_eq!(r["bytes"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn the_c_entry_point_round_trips() {
        let req = std::ffi::CString::new(r#"{"op":"random","len":4}"#).unwrap();
        let out = unsafe { ratls_crypto(req.as_ptr()) };
        let s = unsafe { std::ffi::CStr::from_ptr(out) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { crate::ratls_free_string(out) };
        assert!(s.starts_with(r#"{"ok":"#), "{s}");
    }
}
