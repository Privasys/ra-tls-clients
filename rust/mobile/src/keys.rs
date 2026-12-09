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

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use ratls_client::xwing;

/// The longest a key may live: one day.
pub const MAX_TTL_SECS: u64 = 86_400;

struct Entry {
    sk: Vec<u8>,
    expires_at: u64,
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
        k.insert(handle.clone(), Entry { sk, expires_at });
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
    if handle.len() != 32 || !handle.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("not a handle".into());
    }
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
    fn sweep_erases_expired_keys() {
        let k = new(60, false).unwrap();
        with_keys(|m| m.get_mut(&k.handle).unwrap().expires_at = now() - 1);
        assert_eq!(sweep(), vec![k.handle.clone()]);
        assert!(!forget(&k.handle));
    }
}
