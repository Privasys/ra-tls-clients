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
//! - `xwing_seal` `{pk, info, aad, pt}` → `{sealed}`
//! - `xwing_key_new` `{ttl_s, persist}` → `{handle, pk, expires_at}`, plus
//!   `store_sk` for a persisted key, which the platform glue keeps and strips
//! - `xwing_key_restore` `{handle, sk, expires_at}` → `{pk}` (platform glue)
//! - `xwing_key_open` `{handle, sealed, info, aad}` → `{pt}`
//! - `xwing_key_forget` `{handle}` → `{forgotten}`
//! - `xwing_key_sweep` `{}` → `{removed}`
//!
//! X-Wing is the HPKE profile's suite (KEM 0x647a, HKDF-SHA256, AES-256-GCM,
//! base mode, single shot), from `ratls_client::xwing`. A sealed message is
//! `enc || ct`. Private keys stay here, named by handles (`keys`), for at
//! most a day; no operation returns one to JavaScript.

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
            "xwing_key_new" => {
                let ttl = req["ttl_s"].as_u64().ok_or("ttl_s required")?;
                let persist = req["persist"].as_bool().unwrap_or(false);
                let k = crate::keys::new(ttl, persist)?;
                let mut out = json!({
                    "handle": k.handle,
                    "pk": hex::encode(&k.pk),
                    "expires_at": k.expires_at,
                });
                if let Some(sk) = k.store_sk {
                    out["store_sk"] = hex::encode(sk).into();
                }
                Ok(out)
            }
            "xwing_key_restore" => {
                let handle = req["handle"].as_str().ok_or("handle required")?;
                let expires_at = req["expires_at"].as_u64().ok_or("expires_at required")?;
                let pk = crate::keys::restore(handle, &bytes(&req, "sk")?, expires_at)?;
                Ok(json!({ "pk": hex::encode(pk) }))
            }
            "xwing_key_open" => {
                let handle = req["handle"].as_str().ok_or("handle required")?;
                let pt = crate::keys::open(
                    handle,
                    &bytes(&req, "sealed")?,
                    &bytes(&req, "info")?,
                    &bytes(&req, "aad")?,
                )?;
                Ok(json!({ "pt": hex::encode(pt) }))
            }
            "xwing_key_forget" => {
                let handle = req["handle"].as_str().ok_or("handle required")?;
                Ok(json!({ "forgotten": crate::keys::forget(handle) }))
            }
            "xwing_key_sweep" => Ok(json!({ "removed": crate::keys::sweep() })),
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
    fn xwing_through_handles() {
        let key = ok(call(
            &json!({"op": "xwing_key_new", "ttl_s": 60}).to_string(),
        ));
        assert!(
            key.get("store_sk").is_none(),
            "an in-memory key is never handed out"
        );
        assert!(key.get("sk").is_none());
        let sealed = ok(call(
            &json!({"op": "xwing_seal", "pk": key["pk"], "info": "69", "aad": "", "pt": "6869"})
                .to_string(),
        ));
        let open = json!({"op": "xwing_key_open", "handle": key["handle"], "sealed": sealed["sealed"], "info": "69", "aad": ""}).to_string();
        assert_eq!(ok(call(&open))["pt"], "6869");
        assert_eq!(
            ok(call(
                &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string()
            ))["forgotten"],
            true
        );
        assert!(
            call(&open).get("error").is_some(),
            "a forgotten handle opens nothing"
        );
    }

    #[test]
    fn a_persisted_key_goes_to_the_glue_and_back() {
        let key = ok(call(
            &json!({"op": "xwing_key_new", "ttl_s": 60, "persist": true}).to_string(),
        ));
        let sk = key["store_sk"].clone();
        assert_eq!(sk.as_str().unwrap().len(), 64);
        ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
        let restored = ok(call(
            &json!({"op": "xwing_key_restore", "handle": key["handle"], "sk": sk, "expires_at": key["expires_at"]})
                .to_string(),
        ));
        assert_eq!(restored["pk"], key["pk"]);
        ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
    }

    #[test]
    fn refusals_are_errors_not_panics() {
        for bad in [
            "not json",
            r#"{"op":"nope"}"#,
            r#"{"op":"hpke_seal"}"#,
            r#"{"op":"random"}"#,
            r#"{"op":"random","len":2000000}"#,
            r#"{"op":"xwing_generate"}"#,
            r#"{"op":"xwing_open","sk":"00","sealed":"00","info":"","aad":""}"#,
            r#"{"op":"xwing_public_key","sk":"00"}"#,
            r#"{"op":"xwing_seal","pk":"00","info":"","aad":"","pt":""}"#,
            r#"{"op":"xwing_key_new"}"#,
            r#"{"op":"xwing_key_new","ttl_s":0}"#,
            r#"{"op":"xwing_key_new","ttl_s":86401}"#,
            r#"{"op":"xwing_key_open","handle":"00","sealed":"00","info":"","aad":""}"#,
            r#"{"op":"xwing_key_restore","handle":"zz","sk":"00","expires_at":1}"#,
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
