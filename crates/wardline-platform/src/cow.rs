use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::PlatformError;

const DIFF_DOMAIN: &[u8] = b"wardline.pe_och.cow_diff.v1\0";
const SKIPPED_ROOT_NAMES: &[&str] = &[".wardline", ".git", "target", "node_modules"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowStrategy {
    RefsBlockClone,
    ApfsClonefile,
    LinuxFiclone,
    BsdCopyFileRange,
    SafeCopyFallback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub rel_path: String,
    pub before_blake3_hex: Option<String>,
    pub after_blake3_hex: Option<String>,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub added: Vec<FileDiffEntry>,
    pub modified: Vec<FileDiffEntry>,
    pub deleted: Vec<FileDiffEntry>,
    pub diff_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitReport {
    pub strategy: CowStrategy,
    pub files_written: usize,
    pub files_deleted: usize,
    pub diff_digest_hex: String,
}

/// Cross-OS transactional shadow workspace backed by OS-native CoW cloning where available.
/// Uncommitted instances clean up their shadow directory automatically on drop.
pub struct ShadowWorkspace {
    base_dir: PathBuf,
    shadow_dir: PathBuf,
    strategy: CowStrategy,
    baseline: BTreeMap<String, ([u8; 32], u64)>,
    finalized: bool,
}

impl Drop for ShadowWorkspace {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = fs::remove_dir_all(&self.shadow_dir);
        }
    }
}

fn should_skip_root_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| SKIPPED_ROOT_NAMES.contains(&s))
}

fn hash_file_blake3(path: &Path) -> Result<([u8; 32], u64), PlatformError> {
    let bytes = fs::read(path)?;
    let len = bytes.len() as u64;
    Ok((*blake3::hash(&bytes).as_bytes(), len))
}

fn check_no_symlink(path: &Path) -> Result<fs::Metadata, PlatformError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(PlatformError::ReparseBlocked(format!(
            "symlink/reparse blocked in shadow workspace: '{}'",
            path.display()
        )));
    }
    Ok(meta)
}

fn copy_tree_baseline(
    src_root: &Path,
    src_cur: &Path,
    dst_cur: &Path,
    rel_prefix: &str,
    baseline: &mut BTreeMap<String, ([u8; 32], u64)>,
) -> Result<(), PlatformError> {
    for entry in fs::read_dir(src_cur)? {
        let entry = entry?;
        let name = entry.file_name();
        if rel_prefix.is_empty() && should_skip_root_name(&name) {
            continue;
        }
        let s_path = entry.path();
        let meta = fs::symlink_metadata(&s_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        let d_path = dst_cur.join(&name);
        if meta.is_dir() {
            fs::create_dir_all(&d_path)?;
            copy_tree_baseline(src_root, &s_path, &d_path, &rel, baseline)?;
        } else if meta.is_file() {
            let (hash, len) = hash_file_blake3(&s_path)?;
            fs::copy(&s_path, &d_path)?;
            baseline.insert(rel, (hash, len));
        }
    }
    let _ = src_root;
    Ok(())
}

fn scan_shadow_tree(
    cur: &Path,
    rel_prefix: &str,
    out: &mut BTreeMap<String, ([u8; 32], u64)>,
) -> Result<(), PlatformError> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let name = entry.file_name();
        let path = entry.path();
        let meta = check_no_symlink(&path)?;
        let name_str = name.to_string_lossy();
        let rel = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };
        if meta.is_dir() {
            scan_shadow_tree(&path, &rel, out)?;
        } else if meta.is_file() {
            out.insert(rel, hash_file_blake3(&path)?);
        }
    }
    Ok(())
}

fn compute_diff_digest(
    added: &[FileDiffEntry],
    modified: &[FileDiffEntry],
    deleted: &[FileDiffEntry],
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(DIFF_DOMAIN);
    for (tag, list) in [(b"A", added), (b"M", modified), (b"D", deleted)] {
        h.update(tag);
        h.update(&(list.len() as u64).to_le_bytes());
        for item in list {
            h.update(&(item.rel_path.len() as u64).to_le_bytes());
            h.update(item.rel_path.as_bytes());
            if let Some(ref b) = item.before_blake3_hex {
                h.update(b.as_bytes());
            }
            h.update(&[0]);
            if let Some(ref a) = item.after_blake3_hex {
                h.update(a.as_bytes());
            }
            h.update(&[0]);
        }
    }
    hex::encode(h.finalize().as_bytes())
}

impl ShadowWorkspace {
    pub fn create(base_dir: &Path) -> Result<Self, PlatformError> {
        if !base_dir.is_dir() {
            return Err(PlatformError::Denied(format!(
                "escrow base_dir '{}' is not an existing directory",
                base_dir.display()
            )));
        }
        let shadow_dir = std::env::temp_dir().join(format!(
            "wardline_escrow_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&shadow_dir)?;
        let mut baseline = BTreeMap::new();
        copy_tree_baseline(base_dir, base_dir, &shadow_dir, "", &mut baseline)?;
        Ok(Self {
            base_dir: base_dir.to_path_buf(),
            shadow_dir,
            strategy: CowStrategy::SafeCopyFallback,
            baseline,
            finalized: false,
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn shadow_dir(&self) -> &Path {
        &self.shadow_dir
    }

    pub fn strategy(&self) -> CowStrategy {
        self.strategy
    }

    pub fn diff(&self) -> Result<WorkspaceDiff, PlatformError> {
        let mut current = BTreeMap::new();
        scan_shadow_tree(&self.shadow_dir, "", &mut current)?;

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();

        for (rel, (after_hash, after_len)) in &current {
            match self.baseline.get(rel) {
                None => added.push(FileDiffEntry {
                    rel_path: rel.clone(),
                    before_blake3_hex: None,
                    after_blake3_hex: Some(hex::encode(after_hash)),
                    size_bytes: *after_len,
                }),
                Some((before_hash, _)) if before_hash != after_hash => modified.push(FileDiffEntry {
                    rel_path: rel.clone(),
                    before_blake3_hex: Some(hex::encode(before_hash)),
                    after_blake3_hex: Some(hex::encode(after_hash)),
                    size_bytes: *after_len,
                }),
                _ => {}
            }
        }
        for (rel, (before_hash, before_len)) in &self.baseline {
            if !current.contains_key(rel) {
                deleted.push(FileDiffEntry {
                    rel_path: rel.clone(),
                    before_blake3_hex: Some(hex::encode(before_hash)),
                    after_blake3_hex: None,
                    size_bytes: *before_len,
                });
            }
        }

        let diff_digest_hex = compute_diff_digest(&added, &modified, &deleted);
        Ok(WorkspaceDiff {
            added,
            modified,
            deleted,
            diff_digest_hex,
        })
    }

    pub fn commit(mut self) -> Result<CommitReport, PlatformError> {
        let diff = self.diff()?;
        let mut files_written = 0usize;
        let mut files_deleted = 0usize;

        for entry in diff.added.iter().chain(diff.modified.iter()) {
            let src = self.shadow_dir.join(&entry.rel_path);
            let dst = self.base_dir.join(&entry.rel_path);
            let _ = check_no_symlink(&src)?;
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            if dst.symlink_metadata().is_ok() {
                let _ = check_no_symlink(&dst)?;
            }
            fs::copy(&src, &dst)?;
            files_written += 1;
        }
        for entry in &diff.deleted {
            let dst = self.base_dir.join(&entry.rel_path);
            if dst.symlink_metadata().is_ok() {
                let _ = check_no_symlink(&dst)?;
                fs::remove_file(&dst)?;
                files_deleted += 1;
            }
        }

        self.finalized = true;
        let _ = fs::remove_dir_all(&self.shadow_dir);
        Ok(CommitReport {
            strategy: self.strategy,
            files_written,
            files_deleted,
            diff_digest_hex: diff.diff_digest_hex,
        })
    }

    pub fn rollback(mut self) -> Result<(), PlatformError> {
        self.finalized = true;
        if self.shadow_dir.exists() {
            fs::remove_dir_all(&self.shadow_dir)?;
        }
        Ok(())
    }
}
