//! Durable, authenticated storage for opaque signing checkpoints.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use ring::{aead, hmac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const HEADER_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Bind state to the provisioned key and checkpoint format.
pub(crate) fn header(public_key: &[u8]) -> [u8; HEADER_LEN] {
    let mut hash = Sha256::new();
    hash.update(b"microtun-signer checkpoint journal v1\0");
    hash.update(public_key);
    hash.finalize().into()
}

/// Each record is a random nonce and an authenticated, encrypted checkpoint.
/// The initial checkpoint is available only in the encrypted private key PEM.
/// The file lock covers reading the current checkpoint, signing and committing.
pub(crate) struct Journal {
    file: File,
    path: PathBuf,
    header: [u8; HEADER_LEN],
    initial: Zeroizing<Vec<u8>>,
    cipher: aead::LessSafeKey,
    capacity: u32,
    high_water: u32,
    failed: bool,
}

impl Journal {
    pub(crate) fn open(
        path: &Path,
        header: [u8; HEADER_LEN],
        initial: &[u8],
        capacity: u32,
    ) -> Result<Self> {
        ensure!(!initial.is_empty(), "empty initial signing checkpoint");
        // The initial checkpoint contains a randomly generated, high-entropy
        // private seed. Derive a separate encryption key with domain separation.
        let prk = hmac::Key::new(hmac::HMAC_SHA256, initial);
        let derived = hmac::sign(&prk, b"microtun-signer checkpoint encryption v1\0");
        let cipher = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, derived.as_ref())
                .map_err(|_| anyhow::anyhow!("cannot initialize signing state encryption"))?,
        );
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("cannot open signing state {}", path.display()))?;
        let mut state = Self {
            file,
            path: path.to_owned(),
            header,
            initial: Zeroizing::new(initial.to_vec()),
            cipher,
            capacity,
            high_water: 0,
            failed: false,
        };
        state.current()?;
        Ok(state)
    }

    fn record_len(&self) -> usize {
        NONCE_LEN + self.initial.len() + TAG_LEN
    }

    fn aad(&self, sequence: u32) -> [u8; HEADER_LEN + 4] {
        let mut aad = [0; HEADER_LEN + 4];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..].copy_from_slice(&sequence.to_be_bytes());
        aad
    }

    fn read_current(&mut self) -> Result<(u32, Zeroizing<Vec<u8>>)> {
        let meta = self.file.metadata()?;
        let named = fs::symlink_metadata(&self.path)?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        ensure!(
            meta.is_file()
                && meta.uid() == uid
                && meta.mode() & 0o777 == 0o600
                && meta.nlink() == 1,
            "signing state must be a regular, single-link, owner-only 0600 file owned by the signer"
        );
        ensure!(
            named.is_file() && (meta.dev(), meta.ino()) == (named.dev(), named.ino()),
            "signing state was replaced"
        );
        let record_len = self.record_len() as u64;
        let payload = meta
            .len()
            .checked_sub(HEADER_LEN as u64)
            .context("invalid signing state length")?;
        ensure!(
            payload % record_len == 0 && payload / record_len <= u64::from(self.capacity),
            "invalid signing state length"
        );
        let count = (payload / record_len) as u32;
        ensure!(count >= self.high_water, "signing state rollback detected");
        self.file.seek(SeekFrom::Start(0))?;
        let mut header = [0; HEADER_LEN];
        self.file.read_exact(&mut header)?;
        ensure!(header == self.header, "mismatched signing state");
        if count == 0 {
            return Ok((0, Zeroizing::new(self.initial.to_vec())));
        }
        // Only the latest record is needed for recovery. Its sequence number
        // is authenticated, so older records cannot be substituted in its slot.
        self.file.seek(SeekFrom::Start(meta.len() - record_len))?;
        let mut nonce = [0; NONCE_LEN];
        self.file.read_exact(&mut nonce)?;
        let mut bytes = Zeroizing::new(vec![0; self.initial.len() + TAG_LEN]);
        self.file.read_exact(&mut bytes)?;
        let len = self
            .cipher
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(self.aad(count)),
                &mut bytes,
            )
            .map_err(|_| anyhow::anyhow!("signing checkpoint authentication failed"))?
            .len();
        bytes.truncate(len);
        Ok((count, bytes))
    }

    pub(crate) fn current(&mut self) -> Result<(u32, Zeroizing<Vec<u8>>)> {
        self.file.lock()?;
        let result = self.read_current();
        self.file.unlock()?;
        let (count, checkpoint) = result?;
        self.high_water = count;
        Ok((count, checkpoint))
    }

    fn append(&mut self, sequence: u32, checkpoint: &[u8]) -> Result<()> {
        ensure!(
            checkpoint.len() == self.initial.len(),
            "invalid checkpoint length"
        );
        let mut nonce = [0; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("checkpoint RNG failed"))?;
        let mut bytes = Zeroizing::new(checkpoint.to_vec());
        let tag = self
            .cipher
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(self.aad(sequence)),
                &mut bytes,
            )
            .map_err(|_| anyhow::anyhow!("checkpoint encryption failed"))?;
        // One contiguous append; a partial record is rejected on recovery.
        let mut record = Vec::with_capacity(self.record_len());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&bytes);
        record.extend_from_slice(tag.as_ref());
        self.file.write_all(&record)?;
        self.file.sync_all()?;
        self.high_water = sequence;
        Ok(())
    }

    /// A failed transaction disables this handle until the key is unlocked again.
    pub(crate) fn transaction<T>(
        &mut self,
        operation: impl FnOnce(u32, &[u8], &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            !self.failed,
            "signing state disabled following a transaction failure"
        );
        self.file.lock()?;
        let result = (|| -> Result<T> {
            let (count, current) = self.read_current()?;
            ensure!(count < self.capacity, "signing key exhausted");
            self.high_water = count;
            let mut committed = false;
            let value = operation(count, &current, &mut |checkpoint| {
                ensure!(!committed, "signing state already committed");
                let (latest, state) = self.read_current()?;
                ensure!(
                    latest == count && *state == *current,
                    "signing state changed during transaction"
                );
                self.append(count + 1, checkpoint)?;
                committed = true;
                Ok(())
            })?;
            ensure!(
                committed,
                "signing operation returned without a durable commit"
            );
            Ok(value)
        })();
        let unlock = self.file.unlock();
        if result.is_err() || unlock.is_err() {
            self.failed = true;
        }
        unlock?;
        result
    }
}

/// Default location for the initial journal emitted by `generate`.
pub(crate) fn generated_state_path(pem: &Path) -> PathBuf {
    let mut name = pem.as_os_str().to_os_string();
    name.push(".state");
    PathBuf::from(name)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temp_state(header: [u8; HEADER_LEN]) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("microtun-state-{}", ulid::Ulid::new()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("key.state");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&header).unwrap();
        file.sync_all().unwrap();
        (dir, path)
    }

    const INITIAL: [u8; 32] = [42; 32];

    fn advance(journal: &mut Journal) -> Result<u32> {
        journal.transaction(|count, current, commit| {
            assert_eq!(current, &[42 + count as u8; 32]);
            commit(&[43 + count as u8; 32])?;
            Ok(count)
        })
    }

    #[test]
    fn journal_survives_reopen_and_concurrent_handles() {
        let header = [9; HEADER_LEN];
        let (dir, path) = temp_state(header);
        let mut counts = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        advance(&mut Journal::open(&path, header, &INITIAL, 17).unwrap()).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        counts.sort_unstable();
        assert_eq!(counts, (0..16).collect::<Vec<_>>());
        let mut journal = Journal::open(&path, header, &INITIAL, 17).unwrap();
        assert_eq!(advance(&mut journal).unwrap(), 16);
        assert!(advance(&mut journal).is_err());
        assert!(Journal::open(&path, [8; HEADER_LEN], &INITIAL, 17).is_err());
        assert!(Journal::open(&path, header, &[0; 32], 17).is_err());
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_rejects_rollback_replacement_and_tampering() {
        let header = [9; HEADER_LEN];
        let (dir, path) = temp_state(header);
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        advance(&mut journal).unwrap();
        let original = fs::read(&path).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(HEADER_LEN as u64)
            .unwrap();
        assert!(advance(&mut journal).is_err());
        drop(journal);
        fs::write(&path, &original).unwrap();
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        fs::rename(&path, dir.join("old")).unwrap();
        fs::copy(dir.join("old"), &path).unwrap();
        assert!(advance(&mut journal).is_err());
        drop(journal);
        let mut corrupt = original.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, corrupt).unwrap();
        assert!(Journal::open(&path, header, &INITIAL, 3).is_err());
        fs::write(&path, &original[..original.len() - 1]).unwrap();
        assert!(Journal::open(&path, header, &INITIAL, 3).is_err());
        fs::remove_file(&path).unwrap();
        assert!(Journal::open(&path, header, &INITIAL, 3).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_rejects_replayed_record_at_new_sequence() {
        let header = [9; HEADER_LEN];
        let (dir, path) = temp_state(header);
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        advance(&mut journal).unwrap();
        let first = fs::read(&path).unwrap();
        // The journal contains ciphertext, not the next private checkpoint.
        assert!(!first.windows(32).any(|window| window == &[43; 32]));
        advance(&mut journal).unwrap();
        drop(journal);
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(first.len() as u64)).unwrap();
        file.write_all(&first[HEADER_LEN..]).unwrap();
        drop(file);
        assert!(Journal::open(&path, header, &INITIAL, 3).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn transaction_requires_commit_and_disables_failed_handle() {
        let header = [9; HEADER_LEN];
        let (dir, path) = temp_state(header);
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        assert!(journal.transaction(|_, _, _| Ok(())).is_err());
        assert!(advance(&mut journal).is_err());
        drop(journal);
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        assert!(
            journal
                .transaction(|_, _, commit| -> Result<()> {
                    commit(&[43; 32])?;
                    anyhow::bail!("simulated failure after commit");
                })
                .is_err()
        );
        assert!(advance(&mut journal).is_err());
        drop(journal);
        let mut journal = Journal::open(&path, header, &INITIAL, 3).unwrap();
        assert_eq!(advance(&mut journal).unwrap(), 1);
        drop(journal);
        fs::remove_dir_all(dir).unwrap();
    }
}
