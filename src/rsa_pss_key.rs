//! RSA-PSS signing keys with SHA-256 and supported modulus sizes.

use anyhow::{Context, Result, anyhow};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding, der::SecretDocument};
use rand::rngs::OsRng;
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1::DecodeRsaPrivateKey,
    pss::{Signature as RsaPssSignature, SigningKey as RsaPssSigningKey},
    signature::{SignatureEncoding as _, hazmat::RandomizedPrehashSigner as _},
    traits::PublicKeyParts,
};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{config::KeyAlgorithm, key::SignError};

#[derive(Debug, thiserror::Error)]
pub(crate) enum RsaPssKeyError {
    #[error("invalid RSA private key PEM")]
    InvalidPem,
    #[error("unsupported RSA modulus size {0}; expected 2048, 3072 or 4096 bits")]
    UnsupportedModulus(usize),
}

pub(crate) struct RsaPssKey {
    algorithm: KeyAlgorithm,
    signing: RsaPssSigningKey<Sha256>,
}

impl RsaPssKey {
    pub(crate) fn generate(algorithm: KeyAlgorithm) -> Result<Self> {
        let bits = algorithm.rsa_bits().context("not an RSA-PSS algorithm")?;
        let key = RsaPrivateKey::new(&mut OsRng, bits).context("failed to generate an RSA key")?;
        Ok(Self::from_private(key)?)
    }

    /// Classify RSA material by the actual modulus bit length, not its encoding
    /// length or a caller-supplied label. Only supported sizes may be used.
    fn from_private(key: RsaPrivateKey) -> Result<Self, RsaPssKeyError> {
        let algorithm = match key.n().bits() {
            2048 => KeyAlgorithm::RsaPss2048,
            3072 => KeyAlgorithm::RsaPss3072,
            4096 => KeyAlgorithm::RsaPss4096,
            bits => return Err(RsaPssKeyError::UnsupportedModulus(bits)),
        };
        Ok(Self {
            algorithm,
            signing: RsaPssSigningKey::<Sha256>::new(key),
        })
    }

    pub(crate) fn decrypt(pem: &str, password: &[u8]) -> Result<Self> {
        let key = RsaPrivateKey::from_pkcs8_encrypted_pem(pem, password)
            .map_err(|_| anyhow!("decryption failed"))?;
        Ok(Self::from_private(key)?)
    }

    pub(crate) fn from_pkcs8_pem(pem: &str) -> Result<Self, RsaPssKeyError> {
        let key = RsaPrivateKey::from_pkcs8_pem(pem).map_err(|_| RsaPssKeyError::InvalidPem)?;
        Self::from_private(key)
    }

    /// Local imports additionally accept traditional PKCS#1 PEM.
    pub(crate) fn from_import_pem(pem: &str) -> Result<Self, RsaPssKeyError> {
        let key = RsaPrivateKey::from_pkcs8_pem(pem)
            .ok()
            .or_else(|| RsaPrivateKey::from_pkcs1_pem(pem).ok())
            .ok_or(RsaPssKeyError::InvalidPem)?;
        Self::from_private(key)
    }

    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub(crate) fn private_der(&self) -> pkcs8::Result<SecretDocument> {
        let private: &RsaPrivateKey = self.signing.as_ref();
        private.to_pkcs8_der()
    }

    pub(crate) fn private_pem(&self) -> pkcs8::Result<Zeroizing<String>> {
        let private: &RsaPrivateKey = self.signing.as_ref();
        private.to_pkcs8_pem(LineEnding::LF)
    }

    pub(crate) fn public_pem(&self) -> Option<String> {
        RsaPublicKey::from(self.signing.as_ref())
            .to_public_key_pem(LineEnding::LF)
            .ok()
    }

    /// Randomized RSA-PSS over the supplied SHA-256 prehash.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        let signature: RsaPssSignature = self
            .signing
            .sign_prehash_with_rng(&mut OsRng, digest)
            .map_err(|_| SignError::Failed)?;
        Ok(signature.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use pkcs8::DecodePublicKey;
    use rsa::{pss::VerifyingKey, signature::hazmat::PrehashVerifier};

    use super::*;

    #[test]
    fn encrypted_fixtures_preserve_modulus_classification_and_prehash_signatures() {
        for (algorithm, pem, signature_len) in [
            (
                KeyAlgorithm::RsaPss2048,
                include_str!("../tests/fixtures/test-rsa-pss-scrypt.pem"),
                256,
            ),
            (
                KeyAlgorithm::RsaPss3072,
                include_str!("../tests/fixtures/test-rsa-pss-3072-scrypt.pem"),
                384,
            ),
            (
                KeyAlgorithm::RsaPss4096,
                include_str!("../tests/fixtures/test-rsa-pss-4096-scrypt.pem"),
                512,
            ),
        ] {
            let key = RsaPssKey::decrypt(pem, b"test-passphrase").unwrap();
            assert_eq!(key.algorithm(), algorithm);
            let reloaded = RsaPssKey::from_pkcs8_pem(&key.private_pem().unwrap()).unwrap();
            assert_eq!(reloaded.algorithm(), algorithm);
            assert_eq!(reloaded.public_pem(), key.public_pem());
            let digest = [0x5a; 32];
            let signature = reloaded.sign_digest(&digest).unwrap();
            assert_eq!(signature.len(), signature_len);
            let public = RsaPublicKey::from_public_key_pem(&key.public_pem().unwrap()).unwrap();
            VerifyingKey::<Sha256>::new(public)
                .verify_prehash(
                    &digest,
                    &RsaPssSignature::try_from(signature.as_slice()).unwrap(),
                )
                .unwrap();
        }
    }
}
