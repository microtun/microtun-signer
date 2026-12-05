//! Shared firmware context and PKCS#8 envelope handling for post-quantum keys.

use anyhow::{Result, anyhow, ensure};
use pkcs8::{
    EncryptedPrivateKeyInfo,
    der::{Document, SecretDocument},
};

/// Fixed domain separation context for FN-DSA and SLH-DSA.
pub(crate) const CONTEXT: &[u8] = b"microtun-firmware-v1";

pub(crate) fn decrypt_pkcs8(pem: &str, password: &[u8]) -> Result<SecretDocument> {
    let (label, document) = Document::from_pem(pem).map_err(|_| anyhow!("invalid PEM encoding"))?;
    ensure!(label == "ENCRYPTED PRIVATE KEY", "invalid PEM label");
    let encrypted = EncryptedPrivateKeyInfo::try_from(document.as_bytes())
        .map_err(|_| anyhow!("invalid EncryptedPrivateKeyInfo structure"))?;
    encrypted
        .decrypt(password)
        .map_err(|_| anyhow!("decryption failed"))
}

pub(crate) fn decode_pkcs8_pem(pem: &str) -> Result<SecretDocument> {
    let (label, document) =
        SecretDocument::from_pem(pem).map_err(|_| anyhow!("invalid PEM encoding"))?;
    ensure!(label == "PRIVATE KEY", "expected a PRIVATE KEY PEM block");
    Ok(document)
}
