//! SHA-256 fingerprints of DER SubjectPublicKeyInfo (SPKI), independent of
//! PEM line endings and of the certificate wrapper around a public key.

use std::{env, fs, path::PathBuf};

use anyhow::{Context, Result, bail};
use clap::Args;
use pkcs8::{
    der::{Decode as _, Document},
    spki::SubjectPublicKeyInfoRef,
};
use rustls_pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{client, local};

#[derive(Debug, Args)]
pub struct FingerprintArgs {
    /// Immutable signing key ID to fetch (defaults to MICROTUN_SIGNER_KEY_ID
    /// when --pem is not supplied).
    #[arg(short = 'k', long = "key-id", conflicts_with = "pem")]
    key_id: Option<String>,

    /// Local PUBLIC KEY or X.509 CERTIFICATE PEM file. No signer URL needed.
    #[arg(short = 'p', long)]
    pem: Option<PathBuf>,
}

pub async fn run(url: Option<&str>, args: FingerprintArgs) -> Result<()> {
    let pem = Zeroizing::new(if let Some(path) = args.pem {
        fs::read_to_string(&path).with_context(|| format!("failed to read {}", path.display()))?
    } else {
        // An explicitly selected PEM file takes precedence over environment
        // defaults for the remote signer, but not over an explicit --key-id.
        let key_id = match args.key_id {
            Some(key_id) => key_id,
            None => env::var("MICROTUN_SIGNER_KEY_ID")
                .context("--pem or --key-id is required unless MICROTUN_SIGNER_KEY_ID is set")?,
        };
        let url = url.context("--url is required unless MICROTUN_SIGNER_URL is set")?;
        if local::is_local_url(url) {
            local::fetch_public_key(url, &key_id)?
        } else {
            client::fetch_public_key(url, &key_id).await?
        }
    });
    println!("{}", fingerprint(&pem)?);
    Ok(())
}

fn fingerprint(pem: &str) -> Result<String> {
    let pem = pem.trim();
    let label = if pem.starts_with("-----BEGIN PUBLIC KEY-----") {
        "PUBLIC KEY"
    } else if pem.starts_with("-----BEGIN CERTIFICATE-----") {
        "CERTIFICATE"
    } else {
        bail!("expected a PUBLIC KEY or CERTIFICATE PEM (not a private key)");
    };
    if !pem.ends_with(&format!("-----END {label}-----"))
        || pem.matches("-----BEGIN ").count() != 1
        || pem.matches("-----END ").count() != 1
    {
        bail!("expected exactly one complete PEM public key or certificate");
    }
    let (_, document) =
        Document::from_pem(pem).map_err(|_| anyhow::anyhow!("invalid PEM encoding"))?;
    if label == "CERTIFICATE" {
        let certificate = CertificateDer::from(document.as_bytes());
        let cert = webpki::EndEntityCert::try_from(&certificate).map_err(|error| {
            anyhow::anyhow!("invalid or unsupported X.509 certificate: {error}")
        })?;
        let spki = cert.subject_public_key_info();
        hash_spki(spki.as_ref())
    } else {
        hash_spki(document.as_bytes())
    }
}

fn hash_spki(der: &[u8]) -> Result<String> {
    // Validate the SPKI structure without restricting the algorithm OID:
    // this also accepts the signer's provisional FN-DSA public keys and
    // SLH-DSA keys, which OpenSSL may not recognize.
    let spki = SubjectPublicKeyInfoRef::from_der(der)
        .map_err(|_| anyhow::anyhow!("invalid DER SubjectPublicKeyInfo"))?;
    if spki
        .subject_public_key
        .as_bytes()
        .is_none_or(|key| key.is_empty())
    {
        bail!("invalid SubjectPublicKeyInfo public key bit string");
    }
    Ok(hex::encode(Sha256::digest(der)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::KeyAlgorithm, key::UnlockedKeyMaterial};

    const PUBLIC_PEM: &str = include_str!("../tests/fixtures/fingerprint-public.pem");
    const CERT_PEM: &str = include_str!("../tests/fixtures/fingerprint-cert.pem");
    // Independently computed with OpenSSL from the fixture's DER SPKI.
    const EXPECTED: &str = "d56a3b6ab835fb083b367dc141d79d8c19c5a58979ade1f63780c328e8dc18c5";

    #[test]
    fn public_key_and_certificate_have_the_same_fingerprint() {
        assert_eq!(fingerprint(PUBLIC_PEM).unwrap(), EXPECTED);
        assert_eq!(fingerprint(CERT_PEM).unwrap(), EXPECTED);
        assert_eq!(fingerprint(PUBLIC_PEM.trim_end()).unwrap(), EXPECTED);
        assert_eq!(
            fingerprint(&PUBLIC_PEM.replace('\n', "\r\n")).unwrap(),
            EXPECTED
        );
    }

    #[test]
    fn rejects_invalid_or_ambiguous_pem() {
        for pem in [
            "",
            "not a PEM",
            "-----BEGIN PUBLIC KEY-----\n!invalid!\n-----END PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----\nMAsCAQECAQICAQM=\n-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----",
            include_str!("../tests/fixtures/test-p256-encrypted.pem"),
        ] {
            assert!(fingerprint(pem).is_err());
        }
        assert!(fingerprint(&format!("{PUBLIC_PEM}{PUBLIC_PEM}")).is_err());
        assert!(fingerprint(&format!("{CERT_PEM}{CERT_PEM}")).is_err());
        assert!(fingerprint(&format!("{PUBLIC_PEM}trailing text")).is_err());
    }

    #[test]
    fn supports_all_signer_algorithm_families() {
        for algorithm in [
            KeyAlgorithm::P256,
            KeyAlgorithm::Secp256k1,
            KeyAlgorithm::RsaPss2048,
            KeyAlgorithm::FnDsa512Prov,
            KeyAlgorithm::FnDsa1024Prov,
            KeyAlgorithm::SlhDsaSha2_128s,
        ] {
            let key = UnlockedKeyMaterial::generate(algorithm).unwrap();
            let pem = key.public_key_pem().unwrap();
            let (_, document) = Document::from_pem(&pem).unwrap();
            let expected = hex::encode(Sha256::digest(document.as_bytes()));
            assert_eq!(fingerprint(&pem).unwrap(), expected);
        }
    }
}
