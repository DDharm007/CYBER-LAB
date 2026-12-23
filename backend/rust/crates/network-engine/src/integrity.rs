use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use shared_core::hashing::hash_file;
use shared_core::models::FileHashRecord;

const MAX_FILES: usize = 2000;

#[derive(Debug, Clone, Deserialize)]
pub struct IntegrityHashRequest {
    pub root_path: String,
    #[serde(default = "default_max_files")]
    pub max_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityHashResponse {
    pub root_path: String,
    pub records: Vec<FileHashRecord>,
    pub truncated: bool,
}

fn default_max_files() -> usize {
    MAX_FILES
}

pub fn has_traversal_segment(raw: &str) -> bool {
    Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

pub fn hash_directory(root_path: &str, max_files: usize) -> Result<IntegrityHashResponse, String> {
    if has_traversal_segment(root_path) {
        return Err("Path traversal segments ('..') are not permitted".to_string());
    }

    let root = Path::new(root_path)
        .canonicalize()
        .map_err(|_| "Directory does not exist or cannot be accessed".to_string())?;

    if !root.is_dir() {
        return Err("Target path must be a directory".to_string());
    }

    let limit = max_files.clamp(1, MAX_FILES);
    let mut stack = vec![root.clone()];
    let mut records = Vec::new();
    let mut truncated = false;

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(iter) => iter,
            Err(_) => continue,
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => continue,
            };
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                if records.len() >= limit {
                    truncated = true;
                    break;
                }
                if let Ok(mut rec) = hash_file(&entry.path()) {
                    if let Ok(rel) = entry.path().strip_prefix(&root) {
                        rec.path = rel.to_string_lossy().replace('\\', "/");
                    }
                    records.push(rec);
                }
            }
        }
        if truncated {
            break;
        }
    }

    records.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(IntegrityHashResponse {
        root_path: root.to_string_lossy().into_owned(),
        records,
        truncated,
    })
}
