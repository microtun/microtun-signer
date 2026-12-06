//! Provisional FN-DSA signing keys and their degree-specific signing contexts.

use std::sync::Mutex;

use anyhow::{Result, ensure};
use fn_dsa::{
    DomainContext, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_SHA256, KeyPairGenerator as _,
    KeyPairGeneratorStandard, SigningKey as _, SigningKey512, SigningKey1024, sign_key_size,
    signature_size, vrfy_key_size,
};
use pkcs8::{
    AlgorithmIdentifierRef, LineEnding, ObjectIdentifier, PrivateKeyInfo,
    der::{EncodePem, SecretDocument, asn1::BitStringRef},
    spki::SubjectPublicKeyInfoRef,
};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::{config::KeyAlgorithm, key::SignError, pq_key};

/// Unregistered OIDs for this signer's provisional FN-DSA keys.
///
/// NIST has not yet assigned FN-DSA OIDs, and the `fn-dsa` crate implements
/// a best guess at the unpublished FIPS 206 draft. These identifiers are only
/// meaningful between this signer and its verifiers; they will not be reused
/// once standard OIDs exist, which will come with new algorithm names.
const FN_DSA_512_PROV_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.9999.206.512");
const FN_DSA_1024_PROV_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.9999.206.1024");

fn fn_dsa_logn(algorithm: KeyAlgorithm) -> u32 {
    match algorithm {
        KeyAlgorithm::FnDsa512Prov => FN_DSA_LOGN_512,
        KeyAlgorithm::FnDsa1024Prov => FN_DSA_LOGN_1024,
        _ => unreachable!("FN-DSA parameters requested for another algorithm"),
    }
}

fn fn_dsa_algorithm_id(algorithm: KeyAlgorithm) -> AlgorithmIdentifierRef<'static> {
    let oid = match algorithm {
        KeyAlgorithm::FnDsa512Prov => FN_DSA_512_PROV_OID,
        KeyAlgorithm::FnDsa1024Prov => FN_DSA_1024_PROV_OID,
        _ => unreachable!("FN-DSA parameters requested for another algorithm"),
    };
    AlgorithmIdentifierRef {
        oid,
        parameters: None,
    }
}

/// Fixed domain separation context shared by both provisional FN-DSA degrees.
const FN_DSA_CONTEXT: DomainContext<'static> = DomainContext(pq_key::CONTEXT);

/// Degree-specific signing contexts, so a key of the other degree is
/// rejected at decode time. The contexts hold tens of kilobytes of
/// scratch space, hence the boxes.
enum FnDsaSigner {
    Degree512(Box<SigningKey512>),
    Degree1024(Box<SigningKey1024>),
}

impl FnDsaSigner {
    fn decode(algorithm: KeyAlgorithm, private: &[u8]) -> Option<Self> {
        match algorithm {
            KeyAlgorithm::FnDsa512Prov => {
                SigningKey512::decode(private).map(|key| Self::Degree512(Box::new(key)))
            }
            KeyAlgorithm::FnDsa1024Prov => {
                SigningKey1024::decode(private).map(|key| Self::Degree1024(Box::new(key)))
            }
            _ => None,
        }
    }

    fn to_verifying_key(&self, public: &mut [u8]) {
        match self {
            Self::Degree512(key) => key.to_verifying_key(public),
            Self::Degree1024(key) => key.to_verifying_key(public),
        }
    }

    /// HashFN-DSA over a SHA-256 digest, with the fixed firmware context.
    fn sign_digest(&mut self, digest: &[u8; 32], signature: &mut [u8]) -> Option<()> {
        match self {
            Self::Degree512(key) => key.sign(
                &mut OsRng,
                &FN_DSA_CONTEXT,
                &HASH_ID_SHA256,
                digest,
                signature,
            ),
            Self::Degree1024(key) => key.sign(
                &mut OsRng,
                &FN_DSA_CONTEXT,
                &HASH_ID_SHA256,
                digest,
                signature,
            ),
        }
    }
}

/// A provisional FN-DSA key (`fn-dsa-512-prov` or `fn-dsa-1024-prov`).
///
/// The PKCS#8 `privateKey` and SPKI `subjectPublicKey` hold the `fn-dsa`
/// crate's canonical key encodings, unwrapped.
pub(crate) struct FnDsaKey {
    algorithm: KeyAlgorithm,
    private: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
    // Signing reuses per-key precomputation and scratch space in place.
    signer: Mutex<FnDsaSigner>,
}

impl FnDsaKey {
    pub(crate) fn generate(algorithm: KeyAlgorithm) -> Result<Self> {
        let logn = fn_dsa_logn(algorithm);
        let mut private = Zeroizing::new(vec![0; sign_key_size(logn)]);
        let mut public = vec![0; vrfy_key_size(logn)];
        let mut generator = Box::<KeyPairGeneratorStandard>::default();
        generator.keygen(logn, &mut OsRng, &mut private, &mut public);
        let key = Self::from_private(algorithm, &private)?;
        ensure!(
            key.public == public,
            "generated FN-DSA key pair is inconsistent"
        );
        Ok(key)
    }

    fn from_private(algorithm: KeyAlgorithm, private: &[u8]) -> Result<Self> {
        let logn = fn_dsa_logn(algorithm);
        ensure!(
            private.len() == sign_key_size(logn),
            "private key length does not match {}",
            algorithm.as_str()
        );
        let signer = FnDsaSigner::decode(algorithm, private)
            .ok_or_else(|| anyhow::anyhow!("invalid {} private key", algorithm.as_str()))?;
        let mut public = vec![0; vrfy_key_size(logn)];
        signer.to_verifying_key(&mut public);
        Ok(Self {
            algorithm,
            private: Zeroizing::new(private.to_vec()),
            public,
            signer: Mutex::new(signer),
        })
    }

    /// Decode a PKCS#8 PrivateKeyInfo whose OID must match `algorithm`.
    fn from_pkcs8_der(algorithm: KeyAlgorithm, der: &[u8]) -> Result<Self> {
        let info = PrivateKeyInfo::try_from(der)
            .map_err(|_| anyhow::anyhow!("invalid PKCS#8 private key"))?;
        ensure!(
            info.algorithm == fn_dsa_algorithm_id(algorithm),
            "not an {} private key",
            algorithm.as_str()
        );
        let key = Self::from_private(algorithm, info.private_key)?;
        if let Some(public) = info.public_key {
            ensure!(
                public == key.public.as_slice(),
                "embedded public key does not match the private key"
            );
        }
        Ok(key)
    }

    pub(crate) fn decrypt(algorithm: KeyAlgorithm, pem: &str, password: &[u8]) -> Result<Self> {
        let plain = pq_key::decrypt_pkcs8(pem, password)?;
        Self::from_pkcs8_der(algorithm, plain.as_bytes())
    }

    /// Decode an unencrypted PKCS#8 PEM, as kept by the local key store.
    pub(crate) fn from_pkcs8_pem(algorithm: KeyAlgorithm, pem: &str) -> Result<Self> {
        let document = pq_key::decode_pkcs8_pem(pem)?;
        Self::from_pkcs8_der(algorithm, document.as_bytes())
    }

    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub(crate) fn private_der(&self) -> pkcs8::Result<SecretDocument> {
        SecretDocument::try_from(PrivateKeyInfo::new(
            fn_dsa_algorithm_id(self.algorithm),
            &self.private,
        ))
    }

    pub(crate) fn private_pem(&self) -> pkcs8::Result<Zeroizing<String>> {
        Ok(self.private_der()?.to_pem("PRIVATE KEY", LineEnding::LF)?)
    }

    pub(crate) fn public_pem(&self) -> Option<String> {
        let spki = SubjectPublicKeyInfoRef {
            algorithm: fn_dsa_algorithm_id(self.algorithm),
            subject_public_key: BitStringRef::new(0, &self.public).ok()?,
        };
        spki.to_pem(LineEnding::LF).ok()
    }

    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        let mut signature = vec![0; signature_size(fn_dsa_logn(self.algorithm))];
        self.signer
            .lock()
            .map_err(|_| SignError::Failed)?
            .sign_digest(digest, &mut signature)
            .ok_or(SignError::Failed)?;
        Ok(signature)
    }
}

#[cfg(test)]
pub(crate) fn fn_dsa_verify(
    algorithm: KeyAlgorithm,
    public: &[u8],
    signature: &[u8],
    context: &DomainContext<'_>,
    hash_id: &fn_dsa::HashIdentifier,
    message: &[u8],
) -> bool {
    use fn_dsa::{VerifyingKey as _, VerifyingKey512, VerifyingKey1024};
    match algorithm {
        KeyAlgorithm::FnDsa512Prov => VerifyingKey512::decode(public)
            .unwrap()
            .verify(signature, context, hash_id, message),
        KeyAlgorithm::FnDsa1024Prov => VerifyingKey1024::decode(public)
            .unwrap()
            .verify(signature, context, hash_id, message),
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fn_dsa_pkcs8_rejects_wrong_lengths_and_mismatched_public_keys() {
        let key = FnDsaKey::generate(KeyAlgorithm::FnDsa512Prov).unwrap();
        let pem = key.private_pem().unwrap();
        let reloaded = FnDsaKey::from_pkcs8_pem(KeyAlgorithm::FnDsa512Prov, &pem).unwrap();
        assert_eq!(reloaded.public, key.public);
        assert!(FnDsaKey::from_pkcs8_pem(KeyAlgorithm::FnDsa1024Prov, &pem).is_err());

        let algorithm = fn_dsa_algorithm_id(KeyAlgorithm::FnDsa512Prov);
        let truncated = PrivateKeyInfo::new(algorithm, &key.private[1..]);
        let der = SecretDocument::try_from(truncated).unwrap();
        assert!(FnDsaKey::from_pkcs8_der(KeyAlgorithm::FnDsa512Prov, der.as_bytes()).is_err());

        let other = FnDsaKey::generate(KeyAlgorithm::FnDsa512Prov).unwrap();
        let mut mismatched = PrivateKeyInfo::new(algorithm, &key.private);
        mismatched.public_key = Some(&other.public);
        let der = SecretDocument::try_from(mismatched).unwrap();
        assert!(FnDsaKey::from_pkcs8_der(KeyAlgorithm::FnDsa512Prov, der.as_bytes()).is_err());

        let mut matching = PrivateKeyInfo::new(algorithm, &key.private);
        matching.public_key = Some(&key.public);
        let der = SecretDocument::try_from(matching).unwrap();
        FnDsaKey::from_pkcs8_der(KeyAlgorithm::FnDsa512Prov, der.as_bytes()).unwrap();
    }

    #[test]
    fn fn_dsa_signing_is_safe_to_share_between_threads() {
        let key = FnDsaKey::generate(KeyAlgorithm::FnDsa512Prov).unwrap();
        std::thread::scope(|scope| {
            for thread in 0u8..4 {
                let key = &key;
                scope.spawn(move || {
                    for round in 0u8..4 {
                        let digest = [thread ^ round; 32];
                        let signature = key.sign_digest(&digest).unwrap();
                        assert!(fn_dsa_verify(
                            key.algorithm(),
                            &key.public,
                            &signature,
                            &DomainContext(b"microtun-firmware-v1"),
                            &HASH_ID_SHA256,
                            &digest
                        ));
                    }
                });
            }
        });
    }
}
