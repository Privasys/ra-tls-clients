// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The wallet's cryptography, behind one C function.
//!
//! `ratls_crypto` takes a JSON request `{"op": ..., ...}` with every byte
//! string in lowercase hex, and returns JSON: `{"ok": {...}}` or
//! `{"error": "..."}`. One entry point keeps the Swift, Kotlin and JNI glue to
//! a few lines; each operation is here, on a library's own API.
//!
//! Operations:
//! - `random` `{len}` → `{bytes}` (aws-lc-rs SystemRandom, at most 1 MiB)
//! - `xwing_generate` `{}` → `{sk, pk}`
//! - `xwing_public_key` `{sk}` → `{pk}`
//! - `xwing_seal` `{pk, info, aad, pt}` → `{sealed}`
//! - `xwing_open` `{sk, sealed, info, aad}` → `{pt}`
//!
//! X-Wing is the HPKE profile's suite (KEM 0x647a, HKDF-SHA256, AES-256-GCM,
//! base mode, single shot), from `ratls_client::xwing`. A sealed message is
//! `enc || ct`. X-Wing private keys are short-lived by rule; where they are
//! kept is the caller's design, reviewed before any real use.

use std::os::raw::c_char;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ratls_client::xwing;
use serde_json::{json, Value};

const MAX_RANDOM: usize = 1 << 20;

fn bytes(req: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = req[name]
        .as_str()
        .ok_or_else(|| format!("{name} (hex) required"))?;
    hex::decode(s).map_err(|_| format!("{name} is not hex"))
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
            "xwing_generate" => {
                let (sk, pk) = xwing::generate();
                Ok(json!({ "sk": hex::encode(sk), "pk": hex::encode(pk) }))
            }
            "xwing_public_key" => {
                let pk = xwing::public_key(&bytes(&req, "sk")?).map_err(|e| e.to_string())?;
                Ok(json!({ "pk": hex::encode(pk) }))
            }
            "xwing_seal" => {
                let sealed = xwing::seal(
                    &bytes(&req, "pk")?,
                    &bytes(&req, "info")?,
                    &bytes(&req, "aad")?,
                    &bytes(&req, "pt")?,
                )
                .map_err(|e| e.to_string())?;
                Ok(json!({ "sealed": hex::encode(sealed) }))
            }
            "xwing_open" => {
                let pt = xwing::open(
                    &bytes(&req, "sk")?,
                    &bytes(&req, "sealed")?,
                    &bytes(&req, "info")?,
                    &bytes(&req, "aad")?,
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
    fn xwing_through_the_request_form() {
        let keys = ok(call(&json!({"op": "xwing_generate"}).to_string()));
        let pk = ok(call(
            &json!({"op": "xwing_public_key", "sk": keys["sk"]}).to_string(),
        ));
        assert_eq!(pk["pk"], keys["pk"]);
        let sealed = ok(call(
            &json!({"op": "xwing_seal", "pk": keys["pk"], "info": "69", "aad": "", "pt": "6869"})
                .to_string(),
        ));
        let opened = ok(call(
            &json!({"op": "xwing_open", "sk": keys["sk"], "sealed": sealed["sealed"], "info": "69", "aad": ""})
                .to_string(),
        ));
        assert_eq!(opened["pt"], "6869");
    }

    #[test]
    fn refusals_are_errors_not_panics() {
        for bad in [
            "not json",
            r#"{"op":"nope"}"#,
            r#"{"op":"hpke_seal"}"#,
            r#"{"op":"random"}"#,
            r#"{"op":"random","len":2000000}"#,
            r#"{"op":"xwing_public_key","sk":"zz"}"#,
            r#"{"op":"xwing_public_key","sk":"00"}"#,
            r#"{"op":"xwing_seal","pk":"00","info":"","aad":"","pt":""}"#,
            r#"{"op":"xwing_open","sk":"00","sealed":"00","info":"","aad":""}"#,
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
