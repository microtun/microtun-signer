//! SLH-DSA (FIPS 205) signing keys.
//!
//! The service API is digest-only. SLH-DSA signs the 32 digest bytes as the
//! message in pure mode (FIPS 205 algorithm 22), with the same fixed firmware
//! context as FN-DSA. Keys are encoded as in RFC 9909 under
//! `id-slh-dsa-sha2-128s`, which marks them as pure-mode keys.

use anyhow::{Result, anyhow, ensure};
use pkcs8::{
    AlgorithmIdentifierRef, LineEnding, ObjectIdentifier, PrivateKeyInfo,
    der::{EncodePem, SecretDocument, asn1::BitStringRef},
    spki::SubjectPublicKeyInfoRef,
};
use rand::{RngCore, rngs::OsRng};
use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::{config::KeyAlgorithm, key::SignError, pq_key};

pub(crate) use crate::pq_key::CONTEXT;

/// `id-slh-dsa-sha2-128s` (NIST CSOR, RFC 9909).
const SLH_DSA_SHA2_128S_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20");

/// Security parameter n of SLH-DSA-SHA2-128s, in bytes.
const N: usize = 16;
pub(crate) const PUBLIC_KEY_LEN: usize = 2 * N;
pub(crate) const PRIVATE_KEY_LEN: usize = 2 * N + PUBLIC_KEY_LEN;
pub(crate) const SIGNATURE_LEN: usize = 7856;

fn algorithm_id() -> AlgorithmIdentifierRef<'static> {
    AlgorithmIdentifierRef {
        oid: SLH_DSA_SHA2_128S_OID,
        parameters: None,
    }
}

/// Verify a pure SLH-DSA signature over the digest bytes with `context`.
#[cfg(test)]
pub(crate) fn verify_digest(
    public: &[u8],
    context: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
) -> bool {
    let (Ok(verifying_key), Ok(signature)) = (
        VerifyingKey::<Sha2_128s>::try_from(public),
        slh_dsa::Signature::<Sha2_128s>::try_from(signature),
    ) else {
        return false;
    };
    verifying_key
        .try_verify_with_context(digest, context, &signature)
        .is_ok()
}

/// An SLH-DSA-SHA2-128s key (`slh-dsa-sha2-128s`).
///
/// The PKCS#8 `privateKey` holds SK.seed || SK.prf || PK.seed || PK.root and
/// the SPKI `subjectPublicKey` holds PK.seed || PK.root, unwrapped (RFC 9909).
pub(crate) struct SlhDsaKey {
    private: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
    signing: SigningKey<Sha2_128s>,
}

impl SlhDsaKey {
    pub(crate) fn generate() -> Result<Self> {
        let mut seeds = Zeroizing::new([0u8; 3 * N]);
        OsRng
            .try_fill_bytes(seeds.as_mut_slice())
            .map_err(|_| anyhow!("failed to generate SLH-DSA key seeds"))?;
        let signing = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seeds[..N],
            &seeds[N..2 * N],
            &seeds[2 * N..],
        );
        let verifying_key: &VerifyingKey<Sha2_128s> = signing.as_ref();
        let public = verifying_key.to_vec();
        let mut private = Zeroizing::new(Vec::with_capacity(PRIVATE_KEY_LEN));
        private.extend_from_slice(&seeds[..2 * N]);
        private.extend_from_slice(&public);
        Ok(Self {
            private,
            public,
            signing,
        })
    }

    /// Decode SK.seed || SK.prf || PK.seed || PK.root. PK.root is recomputed
    /// from the seeds, so a key whose halves do not belong together (which
    /// would sign without error but never verify) is refused.
    fn from_private(private: &[u8]) -> Result<Self> {
        ensure!(
            private.len() == PRIVATE_KEY_LEN,
            "private key length does not match {}",
            KeyAlgorithm::SlhDsaSha2_128s.as_str()
        );
        let signing = SigningKey::<Sha2_128s>::slh_keygen_internal(
            &private[..N],
            &private[N..2 * N],
            &private[2 * N..3 * N],
        );
        let verifying_key: &VerifyingKey<Sha2_128s> = signing.as_ref();
        let public = verifying_key.to_vec();
        ensure!(
            public == private[2 * N..],
            "invalid {} private key: PK.root does not match the seeds",
            KeyAlgorithm::SlhDsaSha2_128s.as_str()
        );
        Ok(Self {
            private: Zeroizing::new(private.to_vec()),
            public,
            signing,
        })
    }

    /// Decode a PKCS#8 PrivateKeyInfo for SLH-DSA-SHA2-128s.
    fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let info =
            PrivateKeyInfo::try_from(der).map_err(|_| anyhow!("invalid PKCS#8 private key"))?;
        ensure!(
            info.algorithm == algorithm_id(),
            "not an {} private key",
            KeyAlgorithm::SlhDsaSha2_128s.as_str()
        );
        let key = Self::from_private(info.private_key)?;
        if let Some(public) = info.public_key {
            ensure!(
                public == key.public.as_slice(),
                "embedded public key does not match the private key"
            );
        }
        Ok(key)
    }

    pub(crate) fn decrypt(pem: &str, password: &[u8]) -> Result<Self> {
        let plain = pq_key::decrypt_pkcs8(pem, password)?;
        Self::from_pkcs8_der(plain.as_bytes())
    }

    /// Decode an unencrypted PKCS#8 PEM, as kept by the local key store.
    pub(crate) fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        let document = pq_key::decode_pkcs8_pem(pem)?;
        Self::from_pkcs8_der(document.as_bytes())
    }

    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        KeyAlgorithm::SlhDsaSha2_128s
    }

    pub(crate) fn private_der(&self) -> pkcs8::Result<SecretDocument> {
        SecretDocument::try_from(PrivateKeyInfo::new(algorithm_id(), &self.private))
    }

    pub(crate) fn private_pem(&self) -> pkcs8::Result<Zeroizing<String>> {
        Ok(self.private_der()?.to_pem("PRIVATE KEY", LineEnding::LF)?)
    }

    pub(crate) fn public_pem(&self) -> Option<String> {
        let spki = SubjectPublicKeyInfoRef {
            algorithm: algorithm_id(),
            subject_public_key: BitStringRef::new(0, &self.public).ok()?,
        };
        spki.to_pem(LineEnding::LF).ok()
    }

    /// Hedged pure SLH-DSA over the digest bytes, with the firmware context.
    ///
    /// The signature is verified before it is returned. That costs well under
    /// a millisecond next to a signing time of a tenth of a second or more,
    /// and stops a fault during signing from releasing a corrupted signature,
    /// which for hash-based signatures can leak one-time key material.
    ///
    /// Signing is slow: keep it off async executor threads.
    pub(crate) fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        let mut opt_rand = [0u8; N];
        OsRng
            .try_fill_bytes(&mut opt_rand)
            .map_err(|_| SignError::Failed)?;
        let signature = self
            .signing
            .try_sign_with_context(digest, CONTEXT, Some(&opt_rand))
            .map_err(|_| SignError::Failed)?;
        let verifying_key: &VerifyingKey<Sha2_128s> = self.signing.as_ref();
        verifying_key
            .try_verify_with_context(digest, CONTEXT, &signature)
            .map_err(|_| SignError::Failed)?;
        let signature = signature.to_vec();
        debug_assert_eq!(signature.len(), SIGNATURE_LEN);
        Ok(signature)
    }

    #[cfg(test)]
    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public
    }
}

#[cfg(test)]
mod tests {
    use pkcs8::der::{Decode as _, Document};

    use super::*;

    const DIGEST: [u8; 32] = [0x5a; 32];

    #[test]
    fn signs_the_digest_bytes_with_the_firmware_context() {
        let key = SlhDsaKey::generate().unwrap();
        let signature = key.sign_digest(&DIGEST).unwrap();
        assert_eq!(signature.len(), SIGNATURE_LEN);
        assert_eq!(key.public.len(), PUBLIC_KEY_LEN);
        assert!(verify_digest(&key.public, CONTEXT, &DIGEST, &signature));

        // Hedged: the same digest signs differently each time.
        assert_ne!(signature, key.sign_digest(&DIGEST).unwrap());

        let mut other_digest = DIGEST;
        other_digest[0] ^= 1;
        assert!(!verify_digest(
            &key.public,
            CONTEXT,
            &other_digest,
            &signature
        ));
        for wrong_context in [&b""[..], b"microtun-firmware-v2"] {
            assert!(!verify_digest(
                &key.public,
                wrong_context,
                &DIGEST,
                &signature
            ));
        }
        let other = SlhDsaKey::generate().unwrap();
        assert!(!verify_digest(&other.public, CONTEXT, &DIGEST, &signature));
    }

    #[test]
    fn pkcs8_and_spki_follow_rfc_9909() {
        let key = SlhDsaKey::generate().unwrap();
        let der = key.private_der().unwrap();
        let info = PrivateKeyInfo::try_from(der.as_bytes()).unwrap();
        assert_eq!(info.algorithm.oid.to_string(), "2.16.840.1.101.3.4.3.20");
        assert!(info.algorithm.parameters.is_none());
        assert_eq!(info.private_key.len(), PRIVATE_KEY_LEN);
        assert!(info.public_key.is_none());

        let pem = key.public_pem().unwrap();
        let (label, document) = Document::from_pem(&pem).unwrap();
        assert_eq!(label, "PUBLIC KEY");
        let spki = SubjectPublicKeyInfoRef::from_der(document.as_bytes()).unwrap();
        assert_eq!(spki.algorithm, algorithm_id());
        assert_eq!(spki.subject_public_key.raw_bytes(), key.public.as_slice());

        let reloaded = SlhDsaKey::from_pkcs8_pem(&key.private_pem().unwrap()).unwrap();
        assert_eq!(reloaded.public, key.public);
        assert_eq!(*reloaded.private, *key.private);
    }

    #[test]
    fn pkcs8_rejects_wrong_oids_lengths_and_mismatched_keys() {
        let key = SlhDsaKey::generate().unwrap();
        let encode = |oid: ObjectIdentifier, private: &[u8], public: Option<&[u8]>| {
            let mut info = PrivateKeyInfo::new(
                AlgorithmIdentifierRef {
                    oid,
                    parameters: None,
                },
                private,
            );
            info.public_key = public;
            SecretDocument::try_from(info).unwrap()
        };
        let oid = SLH_DSA_SHA2_128S_OID;

        // Other parameter sets, pre-hash keys and FN-DSA keys.
        for other_oid in [
            "2.16.840.1.101.3.4.3.21",
            "2.16.840.1.101.3.4.3.35",
            "1.3.9999.206.512",
        ] {
            let der = encode(ObjectIdentifier::new_unwrap(other_oid), &key.private, None);
            assert!(
                SlhDsaKey::from_pkcs8_der(der.as_bytes()).is_err(),
                "{other_oid}"
            );
        }

        let short = encode(oid, &key.private[..PRIVATE_KEY_LEN - 1], None);
        assert!(SlhDsaKey::from_pkcs8_der(short.as_bytes()).is_err());

        // Seeds from one key, public half from another.
        let other = SlhDsaKey::generate().unwrap();
        let mut spliced = key.private[..2 * N].to_vec();
        spliced.extend_from_slice(&other.public);
        let spliced = encode(oid, &spliced, None);
        assert!(SlhDsaKey::from_pkcs8_der(spliced.as_bytes()).is_err());

        let wrong_public = encode(oid, &key.private, Some(&other.public));
        assert!(SlhDsaKey::from_pkcs8_der(wrong_public.as_bytes()).is_err());
        let with_public = encode(oid, &key.private, Some(&key.public));
        SlhDsaKey::from_pkcs8_der(with_public.as_bytes()).unwrap();
    }
}
