use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use walkdir::WalkDir;

/// Compute total apparent byte size of a file or directory without following symlinks.
pub fn path_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };

    if meta.file_type().is_symlink() {
        return meta.len();
    }
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }

    WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let file_type = entry.file_type();
            if file_type.is_file() || file_type.is_symlink() {
                entry.metadata().ok().map(|m| m.len())
            } else {
                None
            }
        })
        .sum()
}

fn is_older_than_meta(meta: &fs::Metadata, max_age: Duration, now: SystemTime) -> bool {
    let Ok(modified) = meta.modified() else {
        return false;
    };
    now.duration_since(modified)
        .map(|elapsed| elapsed >= max_age)
        .unwrap_or(false)
}

/// Return true if `path` has a modification time older than `max_age`.
pub fn is_older_than(path: &Path, max_age: Duration, now: SystemTime) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    is_older_than_meta(&meta, max_age, now)
}

/// Return true if `path` and (when it is a directory) every entry inside its subtree
/// are older than `max_age`, without following symlinks or crossing active sockets/FIFOs.
pub fn is_tree_older_than(path: &Path, max_age: Duration, now: SystemTime) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !is_older_than_meta(&meta, max_age, now) {
        return false;
    }
    if !meta.is_dir() {
        return true;
    }

    for entry_res in WalkDir::new(path).follow_links(false) {
        let Ok(entry) = entry_res else {
            return false;
        };
        let ft = entry.file_type();
        if entry.depth() > 0 && !(ft.is_file() || ft.is_dir() || ft.is_symlink()) {
            return false;
        }
        let Ok(entry_meta) = entry.metadata() else {
            return false;
        };
        if !is_older_than_meta(&entry_meta, max_age, now) {
            return false;
        }
    }
    true
}

/// Return true if both `mtime` and (on Unix) `ctime` of `path` are older than `max_age`.
///
/// Used as a safe fallback for Trash items lacking `.trashinfo`: moving an old file into
/// Trash updates `ctime` without updating `mtime`, so checking both prevents premature deletion.
pub fn is_older_than_mtime_and_ctime(path: &Path, max_age: Duration, now: SystemTime) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !is_older_than_meta(&meta, max_age, now) {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::time::UNIX_EPOCH;

        let Ok(secs) = u64::try_from(meta.ctime()) else {
            return false;
        };
        let nsecs = u32::try_from(meta.ctime_nsec()).unwrap_or(0);
        let ctime = UNIX_EPOCH + Duration::new(secs, nsecs);
        let ctime_expired = now
            .duration_since(ctime)
            .map(|elapsed| elapsed >= max_age)
            .unwrap_or(false);
        if !ctime_expired {
            return false;
        }
    }

    true
}
