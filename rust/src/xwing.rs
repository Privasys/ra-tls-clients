// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! X-Wing HPKE: the Privasys HPKE profile's one sealing suite (KEM X-Wing,
//! 0x647a, ML-KEM-768 + X25519; KDF HKDF-SHA256; AEAD AES-256-GCM), base
//! mode, single shot.
//!
//! It comes from the `hpke` crate through its public API, because AWS-LC, the
//! library everything else here uses, has no X-Wing in its HPKE yet. Only
//! this suite is taken from it. Its randomness comes from aws-lc-rs
//! (`AwsLcRng`), never from a source the crate would pick.
//!
//! Encodings (profile section 3): public key 1216 bytes, private key 32
//! bytes, a sealed message is `enc || ct` with `enc` 1120 bytes and `ct` the
//! plaintext plus a 16-byte tag. An X-Wing private key is short-lived by rule
//! (profile section 10): one operation, one session, at most one day.

use core::convert::Infallible;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

/// The public key's length.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// The private key's length.
pub const PRIVATE_KEY_LEN: usize = 32;
/// The encapsulated key's length, the first part of a sealed message.
pub const ENC_LEN: usize = 1120;
/// The AEAD tag's length, at the end of a sealed message.
pub const TAG_LEN: usize = 16;

/// An X-Wing failure, by step. The library says no more than that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XWingError(pub &'static str);

impl std::fmt::Display for XWingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "x-wing: {}", self.0)
    }
}

impl std::error::Error for XWingError {}

/// AWS-LC's `SystemRandom` as the crate's random source. A failure aborts the
/// process: continuing without randomness is never safe, and the error type
/// is `Infallible` so no caller can ignore one.
pub struct AwsLcRng;

impl rand_core::TryRng for AwsLcRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        if SystemRandom::new().fill(dst).is_err() {
            std::process::abort();
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for AwsLcRng {}

/// A new key pair, (private key, public key), with AWS-LC's randomness.
pub fn generate() -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = XWing::gen_keypair_with_rng(&mut AwsLcRng);
    (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
}

/// The key pair RFC 9180 DeriveKeyPair gives for `ikm`. For the test vector
/// only: a key made from predictable input is no key, so no caller gets this.
#[cfg(test)]
fn derive(ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (sk, pk) = XWing::derive_keypair(ikm);
    (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
}

fn private_key(sk: &[u8]) -> Result<<XWing as hpke::Kem>::PrivateKey, XWingError> {
    if sk.len() != PRIVATE_KEY_LEN {
        return Err(XWingError("private key must be 32 bytes"));
    }
    <XWing as hpke::Kem>::PrivateKey::from_bytes(sk).map_err(|_| XWingError("not a private key"))
}

/// The public key of a private key.
pub fn public_key(sk: &[u8]) -> Result<Vec<u8>, XWingError> {
    Ok(XWing::sk_to_pk(&private_key(sk)?).to_bytes().to_vec())
}

/// Seal `plaintext` to `public_key`: `enc || ct`.
pub fn seal(
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, XWingError> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(XWingError("public key must be 1216 bytes"));
    }
    let pk = <XWing as hpke::Kem>::PublicKey::from_bytes(public_key)
        .map_err(|_| XWingError("not a public key"))?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        aad,
        &mut AwsLcRng,
    )
    .map_err(|_| XWingError("seal"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open `enc || ct` sealed to the public key of `private_key`.
pub fn open(
    private_key_bytes: &[u8],
    sealed: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, XWingError> {
    if sealed.len() < ENC_LEN + TAG_LEN {
        return Err(XWingError("sealed message too short"));
    }
    let sk = private_key(private_key_bytes)?;
    let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(&sealed[..ENC_LEN])
        .map_err(|_| XWingError("not an encapsulated key"))?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        info,
        &sealed[ENC_LEN..],
        aad,
    )
    .map_err(|_| XWingError("open"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::digest;

    /// The profile's test vector (hpke-profile-vectors.json), made with Go 1.26.
    const VECTOR: &str = include_str!("../tests/vectors/hpke-profile-vectors.json");

    #[test]
    fn the_profile_vector_derives_and_opens() {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        assert_eq!(v["suite"]["kem"], "0x647a");
        let (sk, pk) = derive(&h("recipient_ikm_hex"));
        assert_eq!(
            hex::encode(&sk),
            v["recipient_private_key_hex"].as_str().unwrap()
        );
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        assert_eq!(
            hex::encode(digest::digest(&digest::SHA256, &pk)),
            v["recipient_public_key_sha256"].as_str().unwrap()
        );
        assert_eq!(public_key(&sk).unwrap(), pk);
        let info = v["info_utf8"].as_str().unwrap().as_bytes();
        let aad = v["aad_utf8"].as_str().unwrap().as_bytes();
        let sealed = h("sealed_hex");
        assert_eq!(
            open(&sk, &sealed, info, aad).unwrap(),
            v["plaintext_utf8"].as_str().unwrap().as_bytes()
        );

        // One bit changed in enc, in the ciphertext, in the aad or in the
        // info: never opens (profile section 8).
        for i in [0, ENC_LEN - 1, ENC_LEN, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&sk, &bad, info, aad).is_err(), "bit at {i}");
        }
        let mut aad2 = aad.to_vec();
        aad2[0] ^= 1;
        assert!(open(&sk, &sealed, info, &aad2).is_err(), "aad");
        let mut info2 = info.to_vec();
        info2[0] ^= 1;
        assert!(open(&sk, &sealed, &info2, aad).is_err(), "info");
    }

    #[test]
    fn a_fresh_key_round_trips_and_sizes_hold() {
        let (sk, pk) = generate();
        assert_eq!((sk.len(), pk.len()), (PRIVATE_KEY_LEN, PUBLIC_KEY_LEN));
        let sealed = seal(&pk, b"info", b"aad", b"hello").unwrap();
        assert_eq!(sealed.len(), ENC_LEN + 5 + TAG_LEN);
        assert_eq!(open(&sk, &sealed, b"info", b"aad").unwrap(), b"hello");
        // Two seals of one message differ: the randomness is used.
        assert_ne!(seal(&pk, b"info", b"aad", b"hello").unwrap(), sealed);
    }

    #[test]
    fn malformed_inputs_are_errors() {
        let (sk, pk) = generate();
        assert!(seal(&pk[..1215], b"", b"", b"x").is_err());
        assert!(open(&sk[..31], &[0u8; ENC_LEN + TAG_LEN], b"", b"").is_err());
        assert!(open(&sk, &[0u8; ENC_LEN + TAG_LEN - 1], b"", b"").is_err());
        assert!(public_key(&[0u8; 31]).is_err());
    }
}
