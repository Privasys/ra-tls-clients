// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! The wallet's cryptography, behind two C functions.
//!
//! Each takes a JSON request `{"op": ..., ...}` with every byte string in
//! lowercase hex, and returns JSON: `{"ok": {...}}` or `{"error": "..."}`.
//!
//! `ratls_crypto` is the app's (its JavaScript calls it through the native
//! module). Its operations:
//! - `random` `{len}` → `{bytes}` (aws-lc-rs SystemRandom, at most 1 MiB)
//! - `xwing_seal` `{pk, info, aad, pt}` → `{sealed}`
//! - `xwing_key_new` `{ttl_s}` → `{handle, pk, expires_at}` (in memory only)
//! - `xwing_key_open` `{handle, sealed, info, aad}` → `{pt}`
//! - `xwing_key_forget` `{handle}` → `{handle, forgotten}`
//! - `xwing_key_sweep` `{}` → `{removed}`
//! - `aes256gcm_seal` `{alias, aad, pt}` → `{sealed}` (`nonce || ct || tag`, the
//!   nonce drawn here)
//! - `aes256gcm_open` `{alias, sealed, aad}` → `{pt}`; an error has the kind
//!   `key_unavailable` (no key under the alias now: its custody could not be
//!   read, retry later) or `auth_failed` (the message did not verify), never
//!   partial plaintext
//!
//! No operation of `ratls_crypto` returns a private key or takes one: this is
//! enforced here, whatever the request holds (a request holding a `key`,
//! `sk`, `store_key` or `store_sk` field is refused), and never left to the glue's
//! reading of it.
//!
//! `ratls_crypto_keystore` is the platform glue's only, never exposed to
//! JavaScript. It makes keys the glue keeps on the device and gives back:
//! - `xwing_key_new_persisted` `{ttl_s}` → `{handle, pk, expires_at, store_sk}`
//! - `xwing_key_restore` `{handle, sk, expires_at}` → `{pk}`
//! - `xwing_key_new_static` `{use}` → `{handle, pk, use, store_sk}`: the one
//!   exception to the one-day life, for the wallet's push keys (`use`:
//!   `"notify"`); the key never expires and opens only its use's `info`
//!   (`keys::Use`)
//! - `xwing_key_restore_static` `{handle, sk, use}` → `{pk}`
//! - `aes256gcm_key_new` `{alias}` → `{alias, store_key}`: an AES-256-GCM key
//!   for data at rest, its bytes handed once for native custody (the iOS
//!   Keychain, WhenUnlockedThisDeviceOnly; or wrapped by a non-exportable
//!   Android Keystore key)
//! - `aes256gcm_key_restore` `{alias, key}` → `{alias}`: put a kept key back
//! - `aes256gcm_key_delete` `{alias}` → `{alias, deleted}` (the wallet wipe;
//!   the glue deletes its stored copy)
//!
//! X-Wing is the HPKE profile's suite (KEM 0x647a, HKDF-SHA256, AES-256-GCM,
//! base mode, single shot), from `ratls_client::xwing`. A sealed message is
//! `enc || ct`. Private keys stay here, named by handles (`keys`), for at
//! most a day.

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

/// A failed request: its message, and for a seal or open the kind the caller
/// acts on (`key_unavailable`, `auth_failed`).
struct Failure {
    msg: String,
    kind: Option<&'static str>,
}

impl From<String> for Failure {
    fn from(msg: String) -> Self {
        Failure { msg, kind: None }
    }
}

impl From<&str> for Failure {
    fn from(msg: &str) -> Self {
        Failure {
            msg: msg.to_string(),
            kind: None,
        }
    }
}

impl From<crate::aead::Fail> for Failure {
    fn from(f: crate::aead::Fail) -> Self {
        Failure {
            msg: f.message(),
            kind: Some(f.kind()),
        }
    }
}

/// Fields that would carry a secret key. JavaScript's entry refuses a request
/// holding any of them, whatever its op, so no key ever comes in that way.
const KEY_FIELDS: [&str; 4] = ["key", "sk", "store_key", "store_sk"];

fn parse(request: &str) -> Result<(Value, String), String> {
    let req: Value =
        serde_json::from_str(request).map_err(|_| "request is not JSON".to_string())?;
    let op = req["op"].as_str().ok_or("op required")?.to_string();
    Ok((req, op))
}

fn answer(r: Result<Value, Failure>) -> Value {
    match r {
        Ok(v) => json!({ "ok": v }),
        Err(Failure { msg, kind: Some(k) }) => json!({ "error": msg, "kind": k }),
        Err(Failure { msg, kind: None }) => json!({ "error": msg }),
    }
}

/// The app's entry (JavaScript). Public for the tests.
pub fn call(request: &str) -> Value {
    answer((|| -> Result<Value, Failure> {
        let (req, op) = parse(request)?;
        if let Some(f) = KEY_FIELDS.iter().find(|f| !req[**f].is_null()) {
            return Err(format!("a key ({f}) is never given here").into());
        }
        match op.as_str() {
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
                // A key kept on the device is made through the glue only.
                if !req["persist"].is_null() && req["persist"] != json!(false) {
                    return Err("a persisted key is made by the platform glue only".into());
                }
                let ttl = req["ttl_s"].as_u64().ok_or("ttl_s required")?;
                let k = crate::keys::new(ttl, false)?;
                Ok(json!({
                    "handle": k.handle,
                    "pk": hex::encode(&k.pk),
                    "expires_at": k.expires_at,
                }))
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
                // The handle is echoed as read here, so the glue deletes the
                // stored copy of exactly the key this call forgot.
                let handle = req["handle"].as_str().ok_or("handle required")?;
                Ok(json!({ "handle": handle, "forgotten": crate::keys::forget(handle) }))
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
            "aes256gcm_seal" => {
                let alias = req["alias"].as_str().ok_or("alias required")?;
                let sealed = crate::aead::seal(alias, &bytes(&req, "aad")?, &bytes(&req, "pt")?)?;
                Ok(json!({ "sealed": hex::encode(sealed) }))
            }
            "aes256gcm_open" => {
                let alias = req["alias"].as_str().ok_or("alias required")?;
                let pt = crate::aead::open(alias, &bytes(&req, "sealed")?, &bytes(&req, "aad")?)?;
                Ok(json!({ "pt": hex::encode(pt) }))
            }
            other => Err(format!("unknown op {other:?}").into()),
        }
    })())
}

/// The platform glue's entry (never JavaScript's). Public for the tests.
pub fn call_keystore(request: &str) -> Value {
    answer((|| -> Result<Value, Failure> {
        let (req, op) = parse(request)?;
        match op.as_str() {
            "xwing_key_new_persisted" => {
                let ttl = req["ttl_s"].as_u64().ok_or("ttl_s required")?;
                let k = crate::keys::new(ttl, true)?;
                let sk = k.store_sk.ok_or("no key to store")?;
                Ok(json!({
                    "handle": k.handle,
                    "pk": hex::encode(&k.pk),
                    "expires_at": k.expires_at,
                    "store_sk": hex::encode(sk),
                }))
            }
            "xwing_key_restore" => {
                let handle = req["handle"].as_str().ok_or("handle required")?;
                let expires_at = req["expires_at"].as_u64().ok_or("expires_at required")?;
                let pk = crate::keys::restore(handle, &bytes(&req, "sk")?, expires_at)?;
                Ok(json!({ "pk": hex::encode(pk) }))
            }
            "xwing_key_new_static" => {
                let use_name = req["use"].as_str().ok_or("use required")?;
                let k = crate::keys::new_static(crate::keys::Use::parse(use_name)?)?;
                let sk = k.store_sk.ok_or("no key to store")?;
                Ok(json!({
                    "handle": k.handle,
                    "pk": hex::encode(&k.pk),
                    "use": use_name,
                    "store_sk": hex::encode(sk),
                }))
            }
            "xwing_key_restore_static" => {
                let handle = req["handle"].as_str().ok_or("handle required")?;
                let use_ = crate::keys::Use::parse(req["use"].as_str().ok_or("use required")?)?;
                let pk = crate::keys::restore_static(handle, &bytes(&req, "sk")?, use_)?;
                Ok(json!({ "pk": hex::encode(pk) }))
            }
            "aes256gcm_key_new" => {
                let alias = req["alias"].as_str().ok_or("alias required")?;
                // The hex string is the hand-off to native custody; the key
                // copy `new` returned is erased when it drops here.
                let k = crate::aead::new(alias)?;
                Ok(json!({ "alias": alias, "store_key": hex::encode(k.bytes()) }))
            }
            "aes256gcm_key_restore" => {
                let alias = req["alias"].as_str().ok_or("alias required")?;
                let mut key = bytes(&req, "key")?;
                let r = crate::aead::restore(alias, &key);
                crate::aead::wipe(&mut key);
                r?;
                Ok(json!({ "alias": alias }))
            }
            "aes256gcm_key_delete" => {
                let alias = req["alias"].as_str().ok_or("alias required")?;
                Ok(json!({ "alias": alias, "deleted": crate::aead::delete(alias) }))
            }
            other => Err(format!("unknown op {other:?}").into()),
        }
    })())
}

/// The app's cryptographic request (see the module comment). Returns a JSON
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

/// The platform glue's request: persisted keys (see the module comment).
/// Returns a JSON string to free with `ratls_free_string`. Never exposed to
/// JavaScript.
///
/// # Safety
/// `request_json` must be a valid NUL-terminated C string or null.
#[no_mangle]
pub unsafe extern "C" fn ratls_crypto_keystore(request_json: *const c_char) -> *mut c_char {
    let out = match crate::read_c_str(request_json) {
        Ok(s) => call_keystore(&s),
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

    // The at-rest key is made and put back through the glue only; JavaScript
    // seals and opens by alias, and no op of its entry takes or returns key
    // bytes.
    #[test]
    fn aes256gcm_by_alias_never_hands_javascript_a_key() {
        let alias = "test.ffi.credentials";
        let made = ok(call_keystore(
            &json!({"op": "aes256gcm_key_new", "alias": alias}).to_string(),
        ));
        let stored = made["store_key"].as_str().unwrap().to_string();
        assert_eq!(stored.len(), 64);
        // JavaScript cannot make, put back or pass a key, under any field.
        for op in [
            "aes256gcm_key_new",
            "aes256gcm_key_restore",
            "aes256gcm_key_delete",
        ] {
            let r = call(&json!({"op": op, "alias": alias}).to_string());
            assert!(
                r["error"].as_str().unwrap().contains("unknown op"),
                "{op}: {r}"
            );
        }
        for field in KEY_FIELDS {
            let mut req = json!({"op": "aes256gcm_seal", "alias": alias, "aad": "", "pt": "00"});
            req[field] = json!(stored);
            let r = call(&req.to_string());
            assert!(
                r.get("ok").is_none() && r["error"].as_str().unwrap().contains("never given"),
                "{field}: {r}"
            );
        }
        let sealed = ok(call(
            &json!({"op": "aes256gcm_seal", "alias": alias, "aad": "61", "pt": "6b657074"})
                .to_string(),
        ));
        assert_eq!(
            sealed.as_object().unwrap().keys().collect::<Vec<_>>(),
            vec!["sealed"]
        );
        assert!(!sealed.to_string().contains(&stored));
        let s = sealed["sealed"].as_str().unwrap().to_string();
        let opened = ok(call(
            &json!({"op": "aes256gcm_open", "alias": alias, "sealed": s, "aad": "61"}).to_string(),
        ));
        assert_eq!(
            opened.as_object().unwrap().keys().collect::<Vec<_>>(),
            vec!["pt"]
        );
        assert_eq!(opened["pt"], "6b657074");
        // A tag flip and another AAD: auth_failed, no plaintext.
        let mut flipped = hex::decode(&s).unwrap();
        *flipped.last_mut().unwrap() ^= 1;
        for (sealed_hex, aad) in [(hex::encode(&flipped), "61"), (s.clone(), "62")] {
            let r = call(
                &json!({"op": "aes256gcm_open", "alias": alias, "sealed": sealed_hex, "aad": aad})
                    .to_string(),
            );
            assert_eq!(r["kind"], "auth_failed", "{r}");
            assert!(r.get("ok").is_none());
        }
        // Deleted (or never put back, e.g. locked custody): key_unavailable.
        assert_eq!(
            ok(call_keystore(
                &json!({"op": "aes256gcm_key_delete", "alias": alias}).to_string()
            ))["deleted"],
            true
        );
        let r = call(
            &json!({"op": "aes256gcm_open", "alias": alias, "sealed": s, "aad": "61"}).to_string(),
        );
        assert_eq!(r["kind"], "key_unavailable", "{r}");
        // The glue puts it back after a restart and the old message opens.
        ok(call_keystore(
            &json!({"op": "aes256gcm_key_restore", "alias": alias, "key": stored}).to_string(),
        ));
        assert_eq!(
            ok(call(
                &json!({"op": "aes256gcm_open", "alias": alias, "sealed": s, "aad": "61"})
                    .to_string()
            ))["pt"],
            "6b657074"
        );
        call_keystore(&json!({"op": "aes256gcm_key_delete", "alias": alias}).to_string());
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
        let key = ok(call_keystore(
            &json!({"op": "xwing_key_new_persisted", "ttl_s": 60}).to_string(),
        ));
        let sk = key["store_sk"].clone();
        assert_eq!(sk.as_str().unwrap().len(), 64);
        let forgot = ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
        assert_eq!(
            forgot["handle"], key["handle"],
            "the forgotten handle is echoed"
        );
        let restored = ok(call_keystore(
            &json!({"op": "xwing_key_restore", "handle": key["handle"], "sk": sk, "expires_at": key["expires_at"]})
                .to_string(),
        ));
        assert_eq!(restored["pk"], key["pk"]);
        ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
    }

    /// Whatever the app sends, its entry never hands out a private key and
    /// never takes one: duplicate keys, odd types and the glue's own ops
    /// included. Decided here, not by any reading of the request elsewhere.
    #[test]
    fn the_app_entry_never_emits_or_takes_a_private_key() {
        let probes = [
            r#"{"op":"xwing_key_new","ttl_s":60,"persist":true}"#,
            r#"{"op":"xwing_key_new","op":"xwing_key_new","ttl_s":60,"persist":true}"#,
            r#"{"op":"xwing_key_new","ttl_s":60,"persist":false,"persist":true}"#,
            r#"{"op":"xwing_key_new","ttl_s":60,"persist":1}"#,
            r#"{"op":"xwing_key_new","ttl_s":60,"persist":"yes"}"#,
            r#"{"op":"xwing_key_new","ttl_s":60,"Persist":true}"#,
            r#"{"op":"xwing_key_new_persisted","ttl_s":60}"#,
            r#"{"op":"xwing_key_restore","handle":"00000000000000000000000000000000","sk":"00","expires_at":1}"#,
            r#"{"op":"random","op":"xwing_key_restore","handle":"00","sk":"00","expires_at":1}"#,
            r#"{"op":"xwing_key_new_static","use":"notify"}"#,
            r#"{"op":"xwing_key_restore_static","handle":"00000000000000000000000000000000","sk":"00","use":"notify"}"#,
            r#"{"op":"xwing_key_new","ttl_s":60}"#,
        ];
        for p in probes {
            let out = call(p).to_string();
            assert!(!out.contains("store_sk"), "{p} → {out}");
            assert!(!out.contains("\"sk\""), "{p} → {out}");
        }
        // The persist and restore attempts are refused outright.
        for p in &probes[..11] {
            if p.contains("Persist") {
                continue; // an unknown field: an ordinary in-memory key
            }
            assert!(call(p).get("error").is_some(), "{p}");
        }
        // And the glue's entry has none of the app's operations.
        for op in [
            "random",
            "xwing_seal",
            "xwing_key_new",
            "xwing_key_open",
            "xwing_key_forget",
        ] {
            assert!(
                call_keystore(&json!({"op": op}).to_string())
                    .get("error")
                    .is_some(),
                "{op}"
            );
        }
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

    #[test]
    fn a_static_push_key_is_made_by_the_glue_and_opens_only_pushes() {
        let key = ok(call_keystore(
            &json!({"op": "xwing_key_new_static", "use": "notify"}).to_string(),
        ));
        assert_eq!(key["use"], "notify");
        assert!(
            key.get("expires_at").is_none(),
            "a static key has no expiry"
        );
        let notify = hex::encode(b"privasys-notify/v2");
        let sealed = ok(call(
            &json!({"op": "xwing_seal", "pk": key["pk"], "info": notify, "aad": "61", "pt": "6869"})
                .to_string(),
        ));
        let opened = ok(call(
            &json!({"op": "xwing_key_open", "handle": key["handle"], "sealed": sealed["sealed"], "info": notify, "aad": "61"})
                .to_string(),
        ));
        assert_eq!(opened["pt"], "6869");
        // A pairing transfer sealed to the same key is refused.
        let pairing = hex::encode(b"privasys-device-pairing/v2");
        let other = ok(call(
            &json!({"op": "xwing_seal", "pk": key["pk"], "info": pairing, "aad": "61", "pt": "6869"})
                .to_string(),
        ));
        assert!(call(
            &json!({"op": "xwing_key_open", "handle": key["handle"], "sealed": other["sealed"], "info": pairing, "aad": "61"})
                .to_string(),
        )
        .get("error")
        .is_some());
        // Sweeping never removes it; forgetting does, and restore brings it back.
        let swept = ok(call(&json!({"op": "xwing_key_sweep"}).to_string()));
        assert!(!swept["removed"]
            .as_array()
            .unwrap()
            .contains(&key["handle"]));
        ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
        let restored = ok(call_keystore(
            &json!({"op": "xwing_key_restore_static", "handle": key["handle"], "sk": key["store_sk"], "use": "notify"})
                .to_string(),
        ));
        assert_eq!(restored["pk"], key["pk"]);
        ok(call(
            &json!({"op": "xwing_key_forget", "handle": key["handle"]}).to_string(),
        ));
        // Unknown uses are refused.
        for bad in [
            json!({"op": "xwing_key_new_static", "use": "pairing"}),
            json!({"op": "xwing_key_new_static"}),
        ] {
            assert!(
                call_keystore(&bad.to_string()).get("error").is_some(),
                "{bad}"
            );
        }
    }
}
