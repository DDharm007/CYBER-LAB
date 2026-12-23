use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::models::FileHashRecord;

const CHUNK_SIZE: usize = 64 * 1024;

/// Computes the SHA-256 digest of a file using streaming 64 KB reads.
pub fn hash_file(path: &Path) -> io::Result<FileHashRecord> {
    let file = File::open(path)?;
    let size_bytes = file.metadata()?.len();
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; CHUNK_SIZE];

    loop {
        let read_bytes = reader.read(&mut buffer)?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buffer[..read_bytes]);
    }

    Ok(FileHashRecord {
        path: path.to_string_lossy().into_owned(),
        sha256: hex::encode(hasher.finalize()),
        size_bytes,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn matches_known_sha256_vector() {
        let mut tmp = NamedTempFile::new().expect("create temp file");
        tmp.write_all(b"abc").expect("write test vector");
        tmp.flush().expect("flush");

        let record = hash_file(tmp.path()).expect("hash file");
        assert_eq!(
            record.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(record.size_bytes, 3);
    }
}
