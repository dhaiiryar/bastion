//! Bounded SHA-256 file digest cache and hashing helpers.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

use ring::digest::{Context, SHA256};

const MAX_SHA256_CACHE_ENTRIES: usize = 4096;
const HASH_READ_CHUNK_SIZE: usize = 64 * 1024;

#[cfg(unix)]
type CacheKey = (u64, u64, i64, i64, u64);

#[cfg(not(unix))]
type CacheKey = (std::path::PathBuf, u64, u128);

/// Bounded in-memory SHA-256 cache keyed by file identity and modification metadata.
#[derive(Debug, Default)]
pub struct Sha256Cache {
    entries: HashMap<CacheKey, String>,
}

impl Sha256Cache {
    /// Creates an empty [`Sha256Cache`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of cached digests.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache contains no digests.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the lowercase hex SHA-256 digest for `path`, reading and caching on miss.
    pub fn get_or_hash(&mut self, path: &Path) -> Option<String> {
        let mut file = File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }

        let key = cache_key(path, &meta);
        if let Some(cached) = self.entries.get(&key) {
            return Some(cached.clone());
        }

        let digest = compute_sha256_hex(&mut file)?;
        if self.entries.len() >= MAX_SHA256_CACHE_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(key, digest.clone());
        Some(digest)
    }
}

/// Computes the lowercase hex SHA-256 digest of the regular file at `path`.
pub fn hash_file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    compute_sha256_hex(&mut file)
}

#[cfg(unix)]
fn cache_key(_path: &Path, meta: &fs::Metadata) -> CacheKey {
    use std::os::unix::fs::MetadataExt as _;
    (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.size())
}

#[cfg(not(unix))]
fn cache_key(path: &Path, meta: &fs::Metadata) -> CacheKey {
    let modified_nanos =
        meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    (path.to_path_buf(), meta.len(), modified_nanos)
}

fn compute_sha256_hex(file: &mut File) -> Option<String> {
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; HASH_READ_CHUNK_SIZE];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => ctx.update(&buf[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Some(hex)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sha256_cache_computes_caches_and_bounds_entries() {
        let dir = TempDir::new().expect("tempdir");
        let bin = dir.path().join("tool");
        fs::write(&bin, b"hello bastion").expect("write bin");

        let mut cache = Sha256Cache::new();
        assert!(cache.is_empty());

        let expected_digest = {
            use std::fmt::Write as _;
            let mut ctx = Context::new(&SHA256);
            ctx.update(b"hello bastion");
            let mut hex = String::with_capacity(64);
            for b in ctx.finish().as_ref() {
                let _ = write!(hex, "{b:02x}");
            }
            hex
        };

        assert_eq!(hash_file_sha256(&bin).as_deref(), Some(expected_digest.as_str()));
        assert_eq!(cache.get_or_hash(&bin).as_deref(), Some(expected_digest.as_str()));
        assert_eq!(cache.len(), 1);
        assert!(!cache.is_empty());

        // Second lookup hits cache.
        assert_eq!(cache.get_or_hash(&bin).as_deref(), Some(expected_digest.as_str()));
        assert_eq!(cache.len(), 1);

        // Missing files and directories return None.
        assert_eq!(hash_file_sha256(&dir.path().join("missing")), None);
        assert_eq!(cache.get_or_hash(dir.path()), None);

        // Verify bound eviction when reaching MAX_SHA256_CACHE_ENTRIES.
        for i in 1..MAX_SHA256_CACHE_ENTRIES {
            #[cfg(unix)]
            let key: CacheKey = (0, i as u64, 0, 0, 0);
            #[cfg(not(unix))]
            let key: CacheKey = (std::path::PathBuf::from(format!("fake-{i}")), 0, 0);
            cache.entries.insert(key, "00".repeat(32));
        }
        assert_eq!(cache.len(), MAX_SHA256_CACHE_ENTRIES);

        let bin2 = dir.path().join("tool2");
        fs::write(&bin2, b"other").expect("write bin2");
        let digest2 = cache.get_or_hash(&bin2);
        assert!(digest2.is_some());
        assert_eq!(cache.len(), 1);
    }
}
