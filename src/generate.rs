//! Offline generation of encrypted service signing keys.

use std::{
    fs,
    io::{ErrorKind, Write as _},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::Args;
use ulid::Ulid;

use crate::{ask_password, config::KeyAlgorithm, key::UnlockedKeyMaterial};

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Algorithm for the new signing key.
    #[arg(short = 'a', long, value_enum)]
    algorithm: KeyAlgorithm,

    /// Destination for the encrypted private key PEM (must not exist).
    #[arg(short = 'o', long, visible_alias = "out")]
    output: PathBuf,
}

pub fn run(args: GenerateArgs) -> Result<()> {
    check_destination(&args.output)?;
    if args.algorithm.is_lms() {
        check_destination(&crate::state::generated_state_path(&args.output))?;
    }
    let passphrase = ask_password("New signing-key passphrase:")?;
    if passphrase.is_empty() {
        bail!("empty passphrase refused");
    }
    let confirmation = ask_password("Confirm signing-key passphrase:")?;
    check_passphrases(&passphrase, &confirmation)?;
    drop(confirmation);

    eprintln!("Generating {} signing key...", args.algorithm.as_str());
    generate_to_file(args.algorithm, &args.output, &passphrase)?;
    println!(
        "created encrypted {} key in {}",
        args.algorithm.as_str(),
        args.output.display()
    );
    if args.algorithm.is_lms() {
        println!(
            "created LMS state journal in {}",
            crate::state::generated_state_path(&args.output).display()
        );
        eprintln!("Keep exactly one authoritative state journal. Never restore or clone it.");
    }
    Ok(())
}

fn check_passphrases(passphrase: &str, confirmation: &str) -> Result<()> {
    if passphrase.is_empty() {
        bail!("empty passphrase refused");
    }
    if passphrase != confirmation {
        bail!("passphrases do not match");
    }
    Ok(())
}

fn check_destination(path: &Path) -> Result<()> {
    if path.file_name().is_none() {
        bail!("--output must name a file");
    }
    match fs::symlink_metadata(path) {
        Ok(_) => bail!(
            "{} already exists; refusing to overwrite it",
            path.display()
        ),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to stat {}", path.display())),
    }
}

fn generate_to_file(algorithm: KeyAlgorithm, path: &Path, passphrase: &str) -> Result<()> {
    check_destination(path)?;
    if passphrase.is_empty() {
        bail!("empty passphrase refused");
    }
    if algorithm.is_lms() {
        check_destination(&crate::state::generated_state_path(path))?;
    }
    let key = UnlockedKeyMaterial::generate(algorithm)?;
    let pem = key.encrypted_private_key_pem(passphrase)?;
    // Publish the journal first. A crash may leave an orphan journal, never
    // a published private key with an uninitialized journal. No auto-repair.
    if let UnlockedKeyMaterial::Lms(lms) = &key {
        publish_pem(
            &crate::state::generated_state_path(path),
            &lms.state_header(),
        )?;
    }
    publish_pem(path, pem.as_bytes())
}

/// Write the complete encrypted PEM to a private staging file in the same
/// directory, then publish by hard-linking. Unlike rename, this never replaces
/// an existing target, including one created concurrently or a symlink.
fn publish_pem(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("--output must name a file")?;
    let staged = parent.join(format!(".microtun-signer-{}.tmp", Ulid::new()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staged)
        .with_context(|| format!("failed to create {}", staged.display()))?;
    let result = (|| -> Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::hard_link(&staged, path)?;
        Ok(())
    })();
    drop(file);
    // Only remove the staging file after we successfully created it ourselves.
    let cleanup = fs::remove_file(&staged);
    result.with_context(|| {
        format!(
            "failed to create {}; existing files are not replaced",
            path.display()
        )
    })?;
    cleanup.with_context(|| format!("key created, but failed to remove {}", staged.display()))?;
    // Persist directory entries, not only file data. Relative bare filenames
    // have an empty parent; in that case sync the current working directory.
    fs::File::open(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })?
    .sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use clap::{Parser, ValueEnum};

    use super::*;
    use crate::{
        Cli, Commands,
        config::{KeyConfig, KeyState},
        key::{KeyMaterial, UnlockOutcome},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;

            let path = std::env::temp_dir().join(format!("microtun-generate-{}", Ulid::new()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn generate_cli_accepts_all_algorithms_and_alias() {
        for algorithm in KeyAlgorithm::value_variants() {
            let cli = Cli::try_parse_from([
                "microtun-signer",
                "generate",
                "-a",
                algorithm.as_str(),
                "-o",
                "key.pem",
            ])
            .unwrap();
            let Commands::Generate(args) = cli.command else {
                panic!("expected generate command");
            };
            assert_eq!(args.algorithm, *algorithm);
            assert_eq!(args.output, PathBuf::from("key.pem"));
        }
        let cli = Cli::try_parse_from([
            "microtun-signer",
            "generate",
            "--algorithm",
            "secp256r1",
            "--out",
            "key.pem",
        ])
        .unwrap();
        assert!(
            matches!(cli.command, Commands::Generate(args) if args.algorithm == KeyAlgorithm::P256)
        );
        assert!(Cli::try_parse_from(["microtun-signer", "generate", "-a", "p256"]).is_err());
        assert!(Cli::try_parse_from(["microtun-signer", "generate", "-o", "key.pem"]).is_err());
        assert!(
            Cli::try_parse_from([
                "microtun-signer",
                "generate",
                "-a",
                "rsa-pss",
                "-o",
                "key.pem",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "microtun-signer",
                "generate",
                "-a",
                "p256",
                "-o",
                "key.pem",
                "--passphrase",
                "secret",
            ])
            .is_err()
        );
    }

    #[test]
    fn rejects_empty_or_mismatched_passphrases() {
        assert!(check_passphrases("", "").is_err());
        assert!(check_passphrases("one", "two").is_err());
        assert!(check_passphrases("one", "one").is_ok());
        let dir = TempDir::new();
        let path = dir.0.join("key.pem");
        assert!(generate_to_file(KeyAlgorithm::P256, &path, "").is_err());
        assert!(!path.exists());
    }

    #[test]
    fn refuses_existing_files_and_symlinks_even_at_publication() {
        let dir = TempDir::new();
        let path = dir.0.join("key.pem");
        fs::write(&path, b"original").unwrap();
        assert!(check_destination(&path).is_err());
        assert!(publish_pem(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"original");
        let dangling = dir.0.join("dangling.pem");
        let missing = dir.0.join("missing.pem");
        symlink(&missing, &dangling).unwrap();
        assert!(check_destination(&dangling).is_err());
        assert!(publish_pem(&dangling, b"replacement").is_err());
        assert!(!missing.exists());
        assert_eq!(fs::read_link(&dangling).unwrap(), missing);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    fn round_trip(algorithm: KeyAlgorithm, signature_len: usize) {
        let dir = TempDir::new();
        let path = dir.0.join("key.pem");
        generate_to_file(algorithm, &path, "test-passphrase").unwrap();
        let pem = fs::read_to_string(&path).unwrap();
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        assert!(!pem.contains("-----BEGIN PRIVATE KEY-----"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        let key = KeyMaterial::load(&KeyConfig {
            id: "generated".into(),
            algorithm,
            pem_path: path,
            lms_state_path: None,
            state: KeyState::Active,
            passphrase_credential: None,
        })
        .unwrap();
        assert!(!key.is_unlocked());
        assert!(key.unlock("wrong-passphrase").is_err());
        assert_eq!(
            key.unlock("test-passphrase").unwrap(),
            UnlockOutcome::Unlocked
        );
        assert!(
            key.public_key_pem()
                .unwrap()
                .starts_with("-----BEGIN PUBLIC KEY-----")
        );
        assert_eq!(key.sign_digest(&[42; 32]).unwrap().len(), signature_len);
    }

    #[test]
    fn generates_lms_and_resumes_after_restart() {
        let dir = TempDir::new();
        let path = dir.0.join("lms.pem");
        let state = crate::state::generated_state_path(&path);
        let algorithm = KeyAlgorithm::LmsSha256M32H5W4;
        generate_to_file(algorithm, &path, "test-passphrase").unwrap();
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut config = KeyConfig {
            id: "generated-lms".into(),
            algorithm,
            pem_path: path.clone(),
            lms_state_path: Some(state.clone()),
            state: KeyState::Active,
            passphrase_credential: None,
        };
        let first = KeyMaterial::load(&config).unwrap();
        assert!(first.unlock("wrong-passphrase").is_err());
        first.unlock("test-passphrase").unwrap();
        let public = first.public_key_pem().unwrap();
        let sig = first.sign_digest(&[42; 32]).unwrap();
        assert_eq!(sig.len(), 2352);
        assert_eq!(&sig[..8], &[0; 8]);
        drop(first);
        let second = KeyMaterial::load(&config).unwrap();
        second.unlock("test-passphrase").unwrap();
        assert_eq!(second.public_key_pem().unwrap(), public);
        assert_eq!(
            &second.sign_digest(&[43; 32]).unwrap()[4..8],
            &1u32.to_be_bytes()
        );
        drop(second);
        config.algorithm = KeyAlgorithm::LmsSha256M32H10W4;
        assert!(
            KeyMaterial::load(&config)
                .unwrap()
                .unlock("test-passphrase")
                .is_err()
        );
        config.algorithm = algorithm;
        fs::remove_file(state).unwrap();
        assert!(
            KeyMaterial::load(&config)
                .unwrap()
                .unlock("test-passphrase")
                .is_err()
        );
        // Never allow generate to silently recreate a lost journal.
        assert!(generate_to_file(algorithm, &path, "test-passphrase").is_err());
    }

    #[test]
    fn generates_p256() {
        round_trip(KeyAlgorithm::P256, 64);
    }

    #[test]
    fn generates_secp256k1() {
        round_trip(KeyAlgorithm::Secp256k1, 64);
    }

    #[test]
    fn generates_rsa_pss_2048() {
        round_trip(KeyAlgorithm::RsaPss2048, 256);
    }

    #[test]
    fn generates_rsa_pss_3072() {
        round_trip(KeyAlgorithm::RsaPss3072, 384);
    }

    #[test]
    fn generates_rsa_pss_4096() {
        round_trip(KeyAlgorithm::RsaPss4096, 512);
    }
}
