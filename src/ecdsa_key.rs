//! ECDSA signing keys for P-256 and secp256k1.

use anyhow::{Result, anyhow, bail};
use k256::ecdsa::{
    Signature as Secp256k1Signature, SigningKey as Secp256k1SigningKey,
    signature::hazmat::PrehashSigner,
};
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding, der::SecretDocument};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{config::KeyAlgorithm, key::SignError};

pub(crate) enum EcdsaKey {
    P256(P256SigningKey),
    Secp256k1(Secp256k1SigningKey),
}

impl EcdsaKey {
    pub(crate) fn generate(algorithm: KeyAlgorithm) -> Result<Self> {
        Ok(match algorithm {
            KeyAlgorithm::P256 => Self::P256(P256SigningKey::random(&mut OsRng)),
            KeyAlgorithm::Secp256k1 => Self::Secp256k1(Secp256k1SigningKey::random(&mut OsRng)),
            _ => bail!("not an ECDSA algorithm"),
        })
    }

    pub(crate) fn decrypt(algorithm: KeyAlgorithm, pem: &str, password: &[u8]) -> Result<Self> {
        Ok(match algorithm {
            KeyAlgorithm::P256 => Self::P256(
                P256SigningKey::from_pkcs8_encrypted_pem(pem, password)
                    .map_err(|_| anyhow!("decryption failed"))?,
            ),
            KeyAlgorithm::Secp256k1 => Self::Secp256k1(
                Secp256k1SigningKey::from_pkcs8_encrypted_pem(pem, password)
                    .map_err(|_| anyhow!("decryption failed"))?,
            ),
            _ => bail!("not an ECDSA algorithm"),
        })
    }

    pub(crate) fn from_pkcs8_pem(algorithm: KeyAlgorithm, pem: &str) -> Result<Self> {
        Ok(match algorithm {
            KeyAlgorithm::P256 => Self::P256(
                P256SigningKey::from_pkcs8_pem(pem)
                    .map_err(|_| anyhow!("invalid PKCS#8 P-256 private key"))?,
            ),
            KeyAlgorithm::Secp256k1 => Self::Secp256k1(
                Secp256k1SigningKey::from_pkcs8_pem(pem)
                    .map_err(|_| anyhow!("invalid PKCS#8 secp256k1 private key"))?,
            ),
            _ => bail!("not an ECDSA algorithm"),
        })
    }

    /// Local imports additionally accept traditional SEC1 PEM.
    pub(crate) fn from_import_pem(algorithm: KeyAlgorithm, pem: &str) -> Result<Self> {
        if let Ok(key) = Self::from_pkcs8_pem(algorithm, pem) {
            return Ok(key);
        }
        Ok(match algorithm {
            KeyAlgorithm::P256 => Self::P256(P256SigningKey::from(
                p256::SecretKey::from_sec1_pem(pem)
                    .map_err(|_| anyhow!("invalid SEC1 P-256 private key"))?,
            )),
            KeyAlgorithm::Secp256k1 => Self::Secp256k1(Secp256k1SigningKey::from(
                k256::SecretKey::from_sec1_pem(pem)
                    .map_err(|_| anyhow!("invalid SEC1 secp256k1 private key"))?,
            )),
            _ => bail!("not an ECDSA algorithm"),
        })
    }

    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::P256(_) => KeyAlgorithm::P256,
            Self::Secp256k1(_) => KeyAlgorithm::Secp256k1,
        }
    }

    pub(crate) fn private_der(&self) -> pkcs8::Result<SecretDocument> {
        match self {
            Self::P256(key) => key.to_pkcs8_der(),
            Self::Secp256k1(key) => key.to_pkcs8_der(),
        }
    }

    pub(crate) fn private_pem(&self) -> pkcs8::Result<Zeroizing<String>> {
        match self {
            Self::P256(key) => key.to_pkcs8_pem(LineEnding::LF),
            Self::Secp256k1(key) => key.to_pkcs8_pem(LineEnding::LF),
        }
    }

    pub(crate) fn public_pem(&self) -> Option<String> {
        match self {
            Self::P256(key) => key.verifying_key().to_public_key_pem(LineEnding::LF).ok(),
            Self::Secp256k1(key) => key.verifying_key().to_public_key_pem(LineEnding::LF).ok(),
        }
    }

    /// Sign the SHA-256 prehash directly, returning a fixed-width r || s signature.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        match self {
            Self::P256(key) => {
                let signature: P256Signature =
                    key.sign_prehash(digest).map_err(|_| SignError::Failed)?;
                Ok(signature.to_bytes().to_vec())
            }
            Self::Secp256k1(key) => {
                let signature: Secp256k1Signature =
                    key.sign_prehash(digest).map_err(|_| SignError::Failed)?;
                Ok(signature.to_bytes().to_vec())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkcs8_round_trip_preserves_curve_public_key_and_signature() {
        for (algorithm, other) in [
            (KeyAlgorithm::P256, KeyAlgorithm::Secp256k1),
            (KeyAlgorithm::Secp256k1, KeyAlgorithm::P256),
        ] {
            let key = EcdsaKey::generate(algorithm).unwrap();
            let pem = key.private_pem().unwrap();
            let reloaded = EcdsaKey::from_pkcs8_pem(algorithm, &pem).unwrap();
            assert_eq!(reloaded.algorithm(), algorithm);
            assert_eq!(reloaded.public_pem(), key.public_pem());
            assert_eq!(
                reloaded.private_der().unwrap().as_bytes(),
                key.private_der().unwrap().as_bytes()
            );
            let digest = [0x5a; 32];
            let signature = key.sign_digest(&digest).unwrap();
            assert_eq!(signature.len(), 64);
            assert_eq!(signature, reloaded.sign_digest(&digest).unwrap());
            assert!(EcdsaKey::from_pkcs8_pem(other, &pem).is_err());
        }
    }
}
