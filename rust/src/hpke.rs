// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! HPKE (RFC 9180), base mode, single shot, from AWS-LC's own implementation
//! (its `EVP_HPKE_*` API). Nothing here is cryptography of ours: this module
//! only calls the library and owns its buffers.
//!
//! KDF HKDF-SHA256 and AEAD AES-256-GCM, with one of two KEMs:
//! DHKEM(X25519, HKDF-SHA256) (KEM id 0x0020) or ML-KEM-768 (KEM id 0x0041).
//! A sealed message is `enc` (the KEM's encapsulation) and the ciphertext
//! with its tag, kept apart so a caller frames them as its profile says.

use aws_lc_sys as sys;

/// The KEMs this module offers, each with HKDF-SHA256 and AES-256-GCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kem {
    /// DHKEM(X25519, HKDF-SHA256), RFC 9180 KEM id 0x0020.
    X25519HkdfSha256,
    /// ML-KEM-768 (FIPS 203), KEM id 0x0041. Its private key is the 64-byte seed.
    MlKem768,
}

impl Kem {
    /// From its name on the wire of the native bridge: "x25519" or "mlkem768".
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x25519" => Some(Kem::X25519HkdfSha256),
            "mlkem768" => Some(Kem::MlKem768),
            _ => None,
        }
    }

    fn evp(self) -> *const sys::EVP_HPKE_KEM {
        // SAFETY: the library returns pointers to its own static tables.
        unsafe {
            match self {
                Kem::X25519HkdfSha256 => sys::EVP_hpke_x25519_hkdf_sha256(),
                Kem::MlKem768 => sys::EVP_hpke_mlkem768(),
            }
        }
    }
}

/// An HPKE failure. The library does not say why; neither do we, beyond the step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeError(pub &'static str);

impl std::fmt::Display for HpkeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hpke: {}", self.0)
    }
}

impl std::error::Error for HpkeError {}

fn kdf() -> *const sys::EVP_HPKE_KDF {
    // SAFETY: a static table of the library.
    unsafe { sys::EVP_hpke_hkdf_sha256() }
}

fn aead() -> *const sys::EVP_HPKE_AEAD {
    // SAFETY: a static table of the library.
    unsafe { sys::EVP_hpke_aes_256_gcm() }
}

/// An `EVP_HPKE_KEY`, freed on drop (the library erases the private key).
struct Key(*mut sys::EVP_HPKE_KEY);

impl Key {
    fn new() -> Result<Self, HpkeError> {
        // SAFETY: allocation by the library; null on failure.
        let p = unsafe { sys::EVP_HPKE_KEY_new() };
        if p.is_null() {
            return Err(HpkeError("key allocation"));
        }
        Ok(Key(p))
    }

    fn from_private(kem: Kem, private_key: &[u8]) -> Result<Self, HpkeError> {
        let key = Key::new()?;
        // SAFETY: key is a fresh EVP_HPKE_KEY; the slice is valid for its length.
        let ok = unsafe {
            sys::EVP_HPKE_KEY_init(key.0, kem.evp(), private_key.as_ptr(), private_key.len())
        };
        if ok != 1 {
            return Err(HpkeError("not a private key of this KEM"));
        }
        Ok(key)
    }

    fn public_key(&self) -> Result<Vec<u8>, HpkeError> {
        let mut out = vec![0u8; sys::EVP_HPKE_MAX_PUBLIC_KEY_LENGTH as usize];
        let mut len = 0usize;
        // SAFETY: out has max_out bytes; len receives the written length.
        let ok =
            unsafe { sys::EVP_HPKE_KEY_public_key(self.0, out.as_mut_ptr(), &mut len, out.len()) };
        if ok != 1 {
            return Err(HpkeError("public key"));
        }
        out.truncate(len);
        Ok(out)
    }

    fn private_key(&self) -> Result<Vec<u8>, HpkeError> {
        let mut out = vec![0u8; sys::EVP_HPKE_MAX_PRIVATE_KEY_LENGTH as usize];
        let mut len = 0usize;
        // SAFETY: as for public_key.
        let ok =
            unsafe { sys::EVP_HPKE_KEY_private_key(self.0, out.as_mut_ptr(), &mut len, out.len()) };
        if ok != 1 {
            return Err(HpkeError("private key"));
        }
        out.truncate(len);
        Ok(out)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: allocated by EVP_HPKE_KEY_new, freed once.
        unsafe { sys::EVP_HPKE_KEY_free(self.0) }
    }
}

/// An `EVP_HPKE_CTX`, freed on drop.
struct Ctx(*mut sys::EVP_HPKE_CTX);

impl Ctx {
    fn new() -> Result<Self, HpkeError> {
        // SAFETY: allocation by the library; null on failure.
        let p = unsafe { sys::EVP_HPKE_CTX_new() };
        if p.is_null() {
            return Err(HpkeError("context allocation"));
        }
        Ok(Ctx(p))
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: allocated by EVP_HPKE_CTX_new, freed once.
        unsafe { sys::EVP_HPKE_CTX_free(self.0) }
    }
}

/// A new key pair: (private key, public key), as the KEM serialises them.
pub fn generate(kem: Kem) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    let key = Key::new()?;
    // SAFETY: key is a fresh EVP_HPKE_KEY; the library draws its own randomness.
    if unsafe { sys::EVP_HPKE_KEY_generate(key.0, kem.evp()) } != 1 {
        return Err(HpkeError("key generation"));
    }
    Ok((key.private_key()?, key.public_key()?))
}

/// The public key of a private key.
pub fn public_key(kem: Kem, private_key: &[u8]) -> Result<Vec<u8>, HpkeError> {
    Key::from_private(kem, private_key)?.public_key()
}

/// Seal `plaintext` to `public_key`: returns (enc, ciphertext with tag).
pub fn seal(
    kem: Kem,
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), HpkeError> {
    let ctx = Ctx::new()?;
    let mut enc = vec![0u8; sys::EVP_HPKE_MAX_ENC_LENGTH as usize];
    let mut enc_len = 0usize;
    // SAFETY: every pointer is valid for the length passed with it.
    let ok = unsafe {
        sys::EVP_HPKE_CTX_setup_sender(
            ctx.0,
            enc.as_mut_ptr(),
            &mut enc_len,
            enc.len(),
            kem.evp(),
            kdf(),
            aead(),
            public_key.as_ptr(),
            public_key.len(),
            info.as_ptr(),
            info.len(),
        )
    };
    if ok != 1 {
        return Err(HpkeError("sender setup (not a public key of this KEM?)"));
    }
    enc.truncate(enc_len);
    // SAFETY: ctx is set up as a sender.
    let overhead = unsafe { sys::EVP_HPKE_CTX_max_overhead(ctx.0) };
    let mut out = vec![0u8; plaintext.len() + overhead];
    let mut out_len = 0usize;
    // SAFETY: out has room for the plaintext plus the AEAD's overhead.
    let ok = unsafe {
        sys::EVP_HPKE_CTX_seal(
            ctx.0,
            out.as_mut_ptr(),
            &mut out_len,
            out.len(),
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    if ok != 1 {
        return Err(HpkeError("seal"));
    }
    out.truncate(out_len);
    Ok((enc, out))
}

/// Open a message sealed to the public key of `private_key`.
pub fn open(
    kem: Kem,
    private_key: &[u8],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let key = Key::from_private(kem, private_key)?;
    let ctx = Ctx::new()?;
    // SAFETY: every pointer is valid for the length passed with it.
    let ok = unsafe {
        sys::EVP_HPKE_CTX_setup_recipient(
            ctx.0,
            key.0,
            kdf(),
            aead(),
            enc.as_ptr(),
            enc.len(),
            info.as_ptr(),
            info.len(),
        )
    };
    if ok != 1 {
        return Err(HpkeError("recipient setup"));
    }
    let mut out = vec![0u8; ciphertext.len()];
    let mut out_len = 0usize;
    // SAFETY: the plaintext is never longer than the ciphertext.
    let ok = unsafe {
        sys::EVP_HPKE_CTX_open(
            ctx.0,
            out.as_mut_ptr(),
            &mut out_len,
            out.len(),
            ciphertext.as_ptr(),
            ciphertext.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    if ok != 1 {
        return Err(HpkeError("open"));
    }
    out.truncate(out_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kem_round_trips_and_refuses_a_change() {
        for kem in [Kem::X25519HkdfSha256, Kem::MlKem768] {
            let (sk, pk) = generate(kem).unwrap();
            assert_eq!(public_key(kem, &sk).unwrap(), pk);
            let (enc, ct) = seal(kem, &pk, b"info", b"aad", b"hello").unwrap();
            assert_eq!(
                open(kem, &sk, &enc, b"info", b"aad", &ct).unwrap(),
                b"hello"
            );
            assert!(
                open(kem, &sk, &enc, b"other", b"aad", &ct).is_err(),
                "{kem:?} info"
            );
            assert!(
                open(kem, &sk, &enc, b"info", b"other", &ct).is_err(),
                "{kem:?} aad"
            );
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert!(
                open(kem, &sk, &enc, b"info", b"aad", &bad).is_err(),
                "{kem:?} ct"
            );
        }
        let (_, pk) = generate(Kem::X25519HkdfSha256).unwrap();
        assert_eq!(pk.len(), 32);
        let (sk, pk) = generate(Kem::MlKem768).unwrap();
        assert_eq!((sk.len(), pk.len()), (64, 1184));
    }
}
