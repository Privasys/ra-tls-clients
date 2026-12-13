// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! AES-256-GCM keys for data at rest, held here by alias.
//!
//! A key is made or put back only through the platform glue
//! (`ratls_crypto_keystore`), which keeps its bytes in native custody (the iOS
//! Keychain, or a blob wrapped by a non-exportable Android Keystore key) and
//! never hands them to JavaScript. JavaScript seals and opens by alias only
//! (`ratls_crypto`). Key bytes are erased here with AWS-LC's OPENSSL_cleanse
//! when a key is deleted or replaced.
//!
//! A sealed message is `nonce (12 bytes) || ciphertext || tag (16 bytes)`; the
//! nonce is drawn here for every seal, never by the caller.

use std::collections::HashMap;
use std::sync::Mutex;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};

pub const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Why a seal or open did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum Fail {
    /// No key under the alias: its custody could not be read (the device is
    /// locked) or it was never put back. Nothing was touched; retry later.
    KeyUnavailable,
    /// The key is here and the message did not verify (tag, nonce, AAD or
    /// ciphertext changed, or too short). No plaintext is returned.
    AuthFailed,
    /// Bad input, or randomness failed.
    Other(String),
}

impl Fail {
    pub fn kind(&self) -> &'static str {
        match self {
            Fail::KeyUnavailable => "key_unavailable",
            Fail::AuthFailed => "auth_failed",
            Fail::Other(_) => "config",
        }
    }
    pub fn message(&self) -> String {
        match self {
            Fail::KeyUnavailable => {
                "the key is not available now (its custody could not be read); nothing was done"
                    .into()
            }
            Fail::AuthFailed => "the message did not verify; no plaintext".into(),
            Fail::Other(m) => m.clone(),
        }
    }
}

/// A key's bytes, erased when dropped. `new` hands one to the glue this way,
/// so the only copy left after the hand-off is the one held here.
pub struct Key([u8; KEY_LEN]);

impl Key {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Erase buf (AWS-LC's OPENSSL_cleanse).
pub fn wipe(buf: &mut [u8]) {
    // SAFETY: a live buffer of buf.len() bytes.
    unsafe { aws_lc_sys::OPENSSL_cleanse(buf.as_mut_ptr().cast(), buf.len()) }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a live buffer of KEY_LEN bytes.
        unsafe { aws_lc_sys::OPENSSL_cleanse(self.0.as_mut_ptr().cast(), KEY_LEN) }
    }
}

static KEYS: Mutex<Option<HashMap<String, Key>>> = Mutex::new(None);

fn with_keys<T>(f: impl FnOnce(&mut HashMap<String, Key>) -> T) -> T {
    let mut guard = KEYS.lock().unwrap_or_else(|p| p.into_inner());
    f(guard.get_or_insert_with(HashMap::new))
}

/// An alias is 1 to 128 characters of letters, digits, '.', '_' or '-'.
pub fn check_alias(alias: &str) -> Result<(), String> {
    let ok = !alias.is_empty()
        && alias.len() <= 128
        && alias
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err("alias must be 1-128 characters of letters, digits, '.', '_' or '-'".into())
    }
}

/// A new key under alias, refused when one is already loaded there (the glue
/// puts a stored key back with `restore` instead). Returns its bytes once, for
/// the glue to keep in native custody.
pub fn new(alias: &str) -> Result<Key, String> {
    check_alias(alias)?;
    let mut handout = Key([0u8; KEY_LEN]);
    SystemRandom::new()
        .fill(&mut handout.0)
        .map_err(|_| "random failed".to_string())?;
    with_keys(|m| {
        if m.contains_key(alias) {
            return Err(format!("a key is already loaded under {alias:?}"));
        }
        m.insert(alias.to_string(), Key(handout.0));
        Ok(handout)
    })
}

/// Put back the key the glue kept for alias. Putting back the same key again
/// is accepted; a different key under a loaded alias is refused.
pub fn restore(alias: &str, key: &[u8]) -> Result<(), String> {
    check_alias(alias)?;
    if key.len() != KEY_LEN {
        return Err(format!("key must be {KEY_LEN} bytes"));
    }
    let mut k = Key([0u8; KEY_LEN]);
    k.0.copy_from_slice(key);
    with_keys(|m| match m.get(alias) {
        Some(have) if aws_lc_rs::constant_time::verify_slices_are_equal(&have.0, &k.0).is_ok() => {
            Ok(())
        }
        Some(_) => Err(format!("a different key is already loaded under {alias:?}")),
        None => {
            m.insert(alias.to_string(), k);
            Ok(())
        }
    })
}

/// Erase the key under alias (the wallet wipe; the glue deletes its stored
/// copy). Whether one was loaded.
pub fn delete(alias: &str) -> bool {
    with_keys(|m| m.remove(alias).is_some())
}

fn sealing_key(alias: &str) -> Result<LessSafeKey, Fail> {
    with_keys(|m| {
        let k = m.get(alias).ok_or(Fail::KeyUnavailable)?;
        let unbound =
            UnboundKey::new(&AES_256_GCM, &k.0).map_err(|_| Fail::Other("key rejected".into()))?;
        Ok(LessSafeKey::new(unbound))
    })
}

/// Seal pt under alias with aad: `nonce || ct || tag`, the nonce drawn here.
pub fn seal(alias: &str, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Fail> {
    check_alias(alias).map_err(Fail::Other)?;
    let key = sealing_key(alias)?;
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Fail::Other("random failed".into()))?;
    seal_with(&key, nonce, aad, pt)
}

fn seal_with(
    key: &LessSafeKey,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, Fail> {
    let mut buf = pt.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut buf,
    )
    .map_err(|_| Fail::Other("seal failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Open a sealed message under alias with aad: the plaintext, or AuthFailed
/// with nothing, or KeyUnavailable when the key is not loaded.
pub fn open(alias: &str, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Fail> {
    check_alias(alias).map_err(Fail::Other)?;
    let key = sealing_key(alias)?;
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(Fail::AuthFailed);
    }
    let (nonce, rest) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Fail::AuthFailed)?;
    let mut buf = rest.to_vec();
    let n = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| Fail::AuthFailed)?
        .len();
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn unique(name: &str) -> String {
        let mut b = [0u8; 6];
        SystemRandom::new().fill(&mut b).unwrap();
        format!("test.{name}.{}", hex::encode(b))
    }

    // Known answers from the GCM specification's test vectors (McGrew and
    // Viega, the AES-256 cases 13, 14 and 16), through the internal seal with
    // a fixed nonce and back through open.
    #[test]
    fn known_answers() {
        let cases = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "",
                "",
                "",
                "530f8afbc74536b9a963b4f1c4cb738b",
            ),
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "000000000000000000000000",
                "00000000000000000000000000000000",
                "",
                "cea7403d4d606b6e074ec5d3baf39d18",
                "d0d1c8a799996bf0265b98b5d48ab919",
            ),
            (
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
                "cafebabefacedbaddecaf888",
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
                "feedfacedeadbeeffeedfacedeadbeefabaddad2",
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
                "76fc6ece0f4e1768cddf8853bb2d551b",
            ),
        ];
        for (key, iv, pt, aad, ct, tag) in cases {
            let alias = unique("kat");
            restore(&alias, &h(key)).unwrap();
            let k = sealing_key(&alias).unwrap();
            let nonce: [u8; NONCE_LEN] = h(iv).try_into().unwrap();
            let sealed = seal_with(&k, nonce, &h(aad), &h(pt)).unwrap();
            assert_eq!(
                hex::encode(&sealed),
                format!("{iv}{ct}{tag}"),
                "case key {key}"
            );
            assert_eq!(open(&alias, &sealed, &h(aad)).unwrap(), h(pt));
            assert!(delete(&alias));
        }
    }

    // Any change to the message, or another AAD, is auth_failed with no
    // plaintext; a key not loaded is key_unavailable.
    #[test]
    fn tamper_wrong_aad_and_locked() {
        let alias = unique("tamper");
        new(&alias).unwrap();
        let sealed = seal(&alias, b"file-1", b"secret").unwrap();
        assert_eq!(open(&alias, &sealed, b"file-1").unwrap(), b"secret");
        for i in [0, NONCE_LEN, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(
                open(&alias, &bad, b"file-1"),
                Err(Fail::AuthFailed),
                "byte {i}"
            );
        }
        assert_eq!(open(&alias, &sealed, b"file-2"), Err(Fail::AuthFailed));
        assert_eq!(
            open(&alias, &sealed[..NONCE_LEN + TAG_LEN - 1], b"file-1"),
            Err(Fail::AuthFailed)
        );
        assert!(delete(&alias));
        assert_eq!(open(&alias, &sealed, b"file-1"), Err(Fail::KeyUnavailable));
        assert_eq!(seal(&alias, b"", b"x"), Err(Fail::KeyUnavailable));
    }

    // The key the glue stored opens, after a restart, what was sealed before.
    #[test]
    fn restore_after_restart_round_trips() {
        let alias = unique("restart");
        let stored = new(&alias).unwrap().bytes().to_vec();
        let sealed = seal(&alias, b"a", b"kept").unwrap();
        assert!(delete(&alias)); // the process ends
        assert_eq!(open(&alias, &sealed, b"a"), Err(Fail::KeyUnavailable));
        restore(&alias, &stored).unwrap(); // the glue puts it back at start
        assert_eq!(open(&alias, &sealed, b"a").unwrap(), b"kept");
        restore(&alias, &stored).unwrap(); // the same key again is fine
        let mut other = stored.clone();
        other[0] ^= 1;
        assert!(
            restore(&alias, &other).is_err(),
            "a different key replaced a loaded one"
        );
        assert!(new(&alias).is_err(), "new over a loaded alias");
        delete(&alias);
    }

    #[test]
    fn nonces_differ_and_aliases_are_checked() {
        let alias = unique("nonce");
        new(&alias).unwrap();
        let a = seal(&alias, b"", b"same").unwrap();
        let b = seal(&alias, b"", b"same").unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        delete(&alias);
        for bad in ["", "a b", "x/y", &"z".repeat(129)] {
            assert!(check_alias(bad).is_err(), "{bad:?}");
        }
        assert!(restore("ok.alias", &[0u8; 31]).is_err());
    }
}
