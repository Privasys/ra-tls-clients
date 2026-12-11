// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Short-lived X-Wing private keys, held here and named by handles.
//!
//! A private key never goes to the app's JavaScript: it is made here, used
//! here to open, and erased here (with AWS-LC's OPENSSL_cleanse) when it is
//! forgotten or has expired. The JavaScript side sees a handle, the public
//! key and the expiry. A key lives at most one day (HPKE profile, section 10).
//!
//! A key made with `persist` is also handed once to the platform glue
//! (`store_sk`), which keeps it encrypted under a hardware key so it outlives
//! the process, and gives it back with `restore` at start-up. The glue strips
//! `store_sk` before anything reaches JavaScript.
//!
//! One exception to the one-day life (HPKE profile section 10, Bertrand,
//! 2026-12-10): the wallet's push keys. A *static* key is made for one use
//! (`Use::Notify`), has no expiry, and opens only messages whose `info` is
//! exactly that use's label, so it can never open a pairing transfer or any
//! other protocol's message, even through a misused handle. Static keys are
//! made and restored through the glue's entry only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ratls_client::xwing;

/// The longest a key may live: one day.
pub const MAX_TTL_SECS: u64 = 86_400;

/// What a static key may open: one use, named by the exact `info` it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// Push notifications from privasys.id (wallet E2).
    Notify,
}

impl Use {
    /// The use as named in requests.
    pub fn parse(s: &str) -> Result<Use, String> {
        match s {
            "notify" => Ok(Use::Notify),
            other => Err(format!("unknown use {other:?}")),
        }
    }

    /// The only `info` a key of this use opens.
    pub fn info(self) -> &'static [u8] {
        match self {
            Use::Notify => b"privasys-notify/v2",
        }
    }
}

/// A static key never expires; it is forgotten explicitly.
const NEVER: u64 = u64::MAX;

struct Entry {
    sk: Vec<u8>,
    expires_at: u64,
    /// Some for a static key: the one use it opens messages for.
    use_: Option<Use>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: sk is a live buffer of sk.len() bytes.
        unsafe { aws_lc_sys::OPENSSL_cleanse(self.sk.as_mut_ptr().cast(), self.sk.len()) }
    }
}

static KEYS: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn with_keys<T>(f: impl FnOnce(&mut HashMap<String, Entry>) -> T) -> T {
    let mut guard = KEYS.lock().unwrap_or_else(|p| p.into_inner());
    f(guard.get_or_insert_with(HashMap::new))
}

fn new_handle() -> Result<String, String> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "random failed".to_string())?;
    Ok(hex::encode(b))
}

/// What `new` gives: the handle, the public key, the expiry, and for a
/// persisted key the private key for the platform glue to store.
pub struct NewKey {
    pub handle: String,
    pub pk: Vec<u8>,
    pub expires_at: u64,
    pub store_sk: Option<Vec<u8>>,
}

/// A new key living `ttl_secs` (1 to MAX_TTL_SECS).
pub fn new(ttl_secs: u64, persist: bool) -> Result<NewKey, String> {
    if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
        return Err("ttl_s must be 1 to 86400".into());
    }
    let (sk, pk) = xwing::generate();
    let handle = new_handle()?;
    let expires_at = now() + ttl_secs;
    let store_sk = persist.then(|| sk.clone());
    with_keys(|k| {
        k.retain(|_, e| e.expires_at > now());
        k.insert(
            handle.clone(),
            Entry {
                sk,
                expires_at,
                use_: None,
            },
        );
    });
    Ok(NewKey {
        handle,
        pk,
        expires_at,
        store_sk,
    })
}

/// Put back a persisted key the platform glue kept. Refuses an expired key,
/// one meant to live longer than a day from now, or a handle already held.
pub fn restore(handle: &str, sk: &[u8], expires_at: u64) -> Result<Vec<u8>, String> {
    check_handle(handle)?;
    let t = now();
    if expires_at <= t || expires_at > t + MAX_TTL_SECS {
        return Err("expired or too far ahead".into());
    }
    let pk = xwing::public_key(sk).map_err(|e| e.to_string())?;
    with_keys(|k| {
        if k.contains_key(handle) {
            return Err("handle already held".to_string());
        }
        k.insert(
            handle.to_string(),
            Entry {
                sk: sk.to_vec(),
                expires_at,
                use_: None,
            },
        );
        Ok(pk)
    })
}

fn check_handle(handle: &str) -> Result<(), String> {
    if handle.len() != 32 || !handle.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("not a handle".into());
    }
    Ok(())
}

/// A new static key for `use_`: no expiry, and its private key handed once to
/// the platform glue to keep (`store_sk`).
pub fn new_static(use_: Use) -> Result<NewKey, String> {
    let (sk, pk) = xwing::generate();
    let handle = new_handle()?;
    let store_sk = Some(sk.clone());
    with_keys(|k| {
        k.insert(
            handle.clone(),
            Entry {
                sk,
                expires_at: NEVER,
                use_: Some(use_),
            },
        );
    });
    Ok(NewKey {
        handle,
        pk,
        expires_at: NEVER,
        store_sk,
    })
}

/// Put back a static key the platform glue kept for `use_`. Refuses a handle
/// already held.
pub fn restore_static(handle: &str, sk: &[u8], use_: Use) -> Result<Vec<u8>, String> {
    check_handle(handle)?;
    let pk = xwing::public_key(sk).map_err(|e| e.to_string())?;
    with_keys(|k| {
        if k.contains_key(handle) {
            return Err("handle already held".to_string());
        }
        k.insert(
            handle.to_string(),
            Entry {
                sk: sk.to_vec(),
                expires_at: NEVER,
                use_: Some(use_),
            },
        );
        Ok(pk)
    })
}

/// Open with the key named by `handle`; an unknown or expired handle refuses.
pub fn open(handle: &str, sealed: &[u8], info: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    with_keys(|k| {
        let t = now();
        k.retain(|_, e| e.expires_at > t);
        let e = k.get(handle).ok_or("unknown or expired key")?;
        if let Some(u) = e.use_ {
            if info != u.info() {
                return Err("this key opens only its own use's messages".into());
            }
        }
        xwing::open(&e.sk, sealed, info, aad).map_err(|e| e.to_string())
    })
}

/// Erase the key now. True if it was held.
pub fn forget(handle: &str) -> bool {
    with_keys(|k| k.remove(handle).is_some())
}

/// Erase every expired key; returns their handles.
pub fn sweep() -> Vec<String> {
    with_keys(|k| {
        let t = now();
        let gone: Vec<String> = k
            .iter()
            .filter(|(_, e)| e.expires_at <= t)
            .map(|(h, _)| h.clone())
            .collect();
        for h in &gone {
            k.remove(h);
        }
        gone
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_opens_until_forgotten() {
        let k = new(60, false).unwrap();
        assert!(k.store_sk.is_none());
        let sealed = xwing::seal(&k.pk, b"i", b"a", b"hello").unwrap();
        assert_eq!(open(&k.handle, &sealed, b"i", b"a").unwrap(), b"hello");
        assert!(forget(&k.handle));
        assert!(open(&k.handle, &sealed, b"i", b"a").is_err());
        assert!(!forget(&k.handle));
    }

    #[test]
    fn a_persisted_key_restores_under_its_handle_only_once() {
        let k = new(60, true).unwrap();
        let sk = k.store_sk.clone().unwrap();
        assert!(
            restore(&k.handle, &sk, k.expires_at).is_err(),
            "held already"
        );
        forget(&k.handle);
        assert_eq!(restore(&k.handle, &sk, k.expires_at).unwrap(), k.pk);
        let sealed = xwing::seal(&k.pk, b"", b"", b"x").unwrap();
        assert_eq!(open(&k.handle, &sealed, b"", b"").unwrap(), b"x");
        forget(&k.handle);
    }

    #[test]
    fn lifetimes_are_bounded() {
        assert!(new(0, false).is_err());
        assert!(new(MAX_TTL_SECS + 1, false).is_err());
        let k = new(60, true).unwrap();
        let sk = k.store_sk.clone().unwrap();
        forget(&k.handle);
        assert!(restore(&k.handle, &sk, now() - 1).is_err(), "expired");
        assert!(
            restore(&k.handle, &sk, now() + MAX_TTL_SECS + 10).is_err(),
            "too far"
        );
        assert!(restore("zz", &sk, k.expires_at).is_err(), "not a handle");
    }

    #[test]
    fn a_static_key_opens_only_its_use_and_never_expires() {
        let k = new_static(Use::Notify).unwrap();
        assert!(k.store_sk.is_some());
        let info = Use::Notify.info();
        let sealed = xwing::seal(&k.pk, info, b"a", b"push").unwrap();
        assert_eq!(open(&k.handle, &sealed, info, b"a").unwrap(), b"push");
        // Another use's message, sealed to this very key, is refused.
        for other in [
            &b"privasys-device-pairing/v2"[..],
            b"privasys-notify/v1",
            b"privasys-notify/v2 ",
            b"",
        ] {
            let s = xwing::seal(&k.pk, other, b"a", b"x").unwrap();
            assert!(open(&k.handle, &s, other, b"a").is_err(), "{other:?}");
        }
        assert!(!sweep().contains(&k.handle), "a static key never expires");
        assert!(open(&k.handle, &sealed, info, b"a").is_ok());
        forget(&k.handle);
    }

    #[test]
    fn a_static_key_restores_under_its_handle_and_keeps_its_use() {
        let k = new_static(Use::Notify).unwrap();
        let sk = k.store_sk.clone().unwrap();
        assert!(
            restore_static(&k.handle, &sk, Use::Notify).is_err(),
            "held already"
        );
        forget(&k.handle);
        assert_eq!(restore_static(&k.handle, &sk, Use::Notify).unwrap(), k.pk);
        let s = xwing::seal(&k.pk, b"privasys-device-pairing/v2", b"", b"x").unwrap();
        assert!(open(&k.handle, &s, b"privasys-device-pairing/v2", b"").is_err());
        let s = xwing::seal(&k.pk, Use::Notify.info(), b"", b"x").unwrap();
        assert_eq!(open(&k.handle, &s, Use::Notify.info(), b"").unwrap(), b"x");
        assert!(
            restore_static("zz", &sk, Use::Notify).is_err(),
            "not a handle"
        );
        forget(&k.handle);
    }

    #[test]
    fn sweep_erases_expired_keys() {
        let k = new(60, false).unwrap();
        with_keys(|m| m.get_mut(&k.handle).unwrap().expires_at = now() - 1);
        // Another test's new() may erase it first (it drops expired keys
        // too, on the same shared map): either way it is gone, and sweep
        // reports it unless that happened.
        let gone = sweep();
        assert!(gone.is_empty() || gone.contains(&k.handle), "{gone:?}");
        assert!(!forget(&k.handle), "an expired key is still held");
    }
}
