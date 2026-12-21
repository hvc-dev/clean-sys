use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rayon::prelude::*;
use walkdir::WalkDir;

use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::is_older_than;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

const STALE_DOWNLOAD_EXTENSIONS: &[&str] = &[
    ".deb",
    ".rpm",
    ".appimage",
    ".iso",
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".tar.bz2",
    ".zip",
    ".7z",
    ".dmg",
    ".exe",
];

const PARTIAL_CHUNK_BYTES: usize = 4096;

/// Scans `~/Downloads` (and configured non-protected dirs) for:
/// - Stale installers/archives (Tier 2, TrashPath)
/// - Broken symlinks (Tier 2, RemovePath)
/// - Large files (Tier 3, ReportOnly)
/// - Duplicate files via 3-stage `size -> partial blake3 -> full blake3` (Tier 3, TrashPath)
pub struct FileScanner {
    now: Option<SystemTime>,
}

impl Default for FileScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl FileScanner {
    pub fn new() -> Self {
        Self { now: None }
    }

    /// Create a `FileScanner` with an explicit clock (for deterministic unit tests).
    pub fn with_clock(now: SystemTime) -> Self {
        Self { now: Some(now) }
    }
}

impl CleanerModule for FileScanner {
    fn id(&self) -> &'static str {
        "files"
    }

    fn display_name(&self) -> &'static str {
        "Stale Downloads, Large & Duplicate Files"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier2Moderate
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.files
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let scan_roots = collect_scan_roots(ctx, &mut warnings);
        if scan_roots.is_empty() {
            return Ok(ScanSummary::new(
                self.id(),
                self.display_name(),
                self.default_tier(),
                items,
                warnings,
            ));
        }

        let now = self.now.unwrap_or_else(SystemTime::now);
        let downloads_dir = ctx.home_dir.join("Downloads");
        let stale_age = Duration::from_secs(
            ctx.config
                .general
                .downloads_max_age_days
                .saturating_mul(86_400),
        );
        let large_min_bytes = ctx
            .config
            .general
            .large_file_min_mb
            .saturating_mul(1024 * 1024);

        let mut candidate_files: Vec<(PathBuf, u64)> = Vec::new();

        for root in &scan_roots {
            for entry in WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_map(Result::ok)
            {
                let path = entry.path().to_path_buf();
                if ctx.safety.is_path_whitelisted(&path) {
                    continue;
                }

                let ft = entry.file_type();
                if ft.is_symlink() {
                    if !path.exists() {
                        items.push(CleanItem {
                            id: format!("files:broken-link:{}", path.display()),
                            module: self.id().to_string(),
                            description: format!("Broken symlink: {}", path.display()),
                            path: Some(path.clone()),
                            size_bytes: 0,
                            tier: RiskTier::Tier2Moderate,
                            action: CleanAction::RemovePath { path },
                        });
                    }
                    continue;
                }

                if !ft.is_file() {
                    continue;
                }

                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                let size = meta.len();
                if size == 0 {
                    continue;
                }

                // 1. Stale installers/archives in ~/Downloads
                if path.starts_with(&downloads_dir)
                    && has_installer_extension(&path)
                    && is_older_than(&path, stale_age, now)
                {
                    items.push(CleanItem {
                        id: format!("files:stale-download:{}", path.display()),
                        module: self.id().to_string(),
                        description: format!(
                            "Stale installer/archive (> {} days): {}",
                            ctx.config.general.downloads_max_age_days,
                            path.display()
                        ),
                        path: Some(path.clone()),
                        size_bytes: size,
                        tier: RiskTier::Tier2Moderate,
                        action: CleanAction::TrashPath { path: path.clone() },
                    });
                }

                // 2. Large file advisory
                if size >= large_min_bytes {
                    items.push(CleanItem {
                        id: format!("files:large:{}", path.display()),
                        module: self.id().to_string(),
                        description: format!("Large file: {}", path.display()),
                        path: Some(path.clone()),
                        size_bytes: size,
                        tier: RiskTier::Tier3Interactive,
                        action: CleanAction::ReportOnly {
                            advice: format!(
                                "Review large file ({} MiB+) and delete manually if no longer needed: {}",
                                ctx.config.general.large_file_min_mb,
                                path.display()
                            ),
                        },
                    });
                }

                candidate_files.push((path, size));
            }
        }

        // 3. Duplicate files via 3-stage pipeline (size -> partial blake3 -> full blake3).
        let duplicate_groups = find_duplicate_groups(&candidate_files);
        for group in duplicate_groups {
            let Some(original) = group.first() else {
                continue;
            };
            for dup in group.iter().skip(1) {
                items.push(CleanItem {
                    id: format!("files:dup:{}", dup.path.display()),
                    module: self.id().to_string(),
                    description: format!(
                        "Duplicate of '{}' : {}",
                        original.path.display(),
                        dup.path.display()
                    ),
                    path: Some(dup.path.clone()),
                    size_bytes: dup.size,
                    tier: RiskTier::Tier3Interactive,
                    action: CleanAction::TrashPath {
                        path: dup.path.clone(),
                    },
                });
            }
        }

        Ok(ScanSummary::new(
            self.id(),
            self.display_name(),
            self.default_tier(),
            items,
            warnings,
        ))
    }
}

#[derive(Debug, Clone)]
pub struct DuplicateCandidate {
    pub path: PathBuf,
    pub size: u64,
}

/// 3-stage duplicate file finder:
/// 1) Group by byte size
/// 2) Compute parallel partial BLAKE3 (first 4KB + last 4KB)
/// 3) Compute parallel full-file BLAKE3 to eliminate hash-prefix false positives
pub fn find_duplicate_groups(files: &[(PathBuf, u64)]) -> Vec<Vec<DuplicateCandidate>> {
    // Stage 1: Group by exact file size
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for (path, size) in files {
        if *size > 0 {
            by_size.entry(*size).or_default().push(path.clone());
        }
    }

    let size_candidates: Vec<(PathBuf, u64)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .flat_map(|(size, paths)| paths.into_iter().map(move |p| (p, size)))
        .collect();

    if size_candidates.is_empty() {
        return Vec::new();
    }

    // Stage 2: Parallel partial hash
    let partial_hashed: Vec<(u64, blake3::Hash, PathBuf)> = size_candidates
        .par_iter()
        .filter_map(|(path, size)| {
            partial_blake3(path, *size)
                .ok()
                .map(|h| (*size, h, path.clone()))
        })
        .collect();

    let mut by_partial: HashMap<(u64, blake3::Hash), Vec<PathBuf>> = HashMap::new();
    for (size, hash, path) in partial_hashed {
        by_partial.entry((size, hash)).or_default().push(path);
    }

    let full_candidates: Vec<(PathBuf, u64)> = by_partial
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .flat_map(|((size, _), paths)| paths.into_iter().map(move |p| (p, size)))
        .collect();

    if full_candidates.is_empty() {
        return Vec::new();
    }

    // Stage 3: Parallel full BLAKE3 hash
    let full_hashed: Vec<(u64, blake3::Hash, PathBuf)> = full_candidates
        .par_iter()
        .filter_map(|(path, size)| full_blake3(path).ok().map(|h| (*size, h, path.clone())))
        .collect();

    let mut by_full: BTreeMap<(u64, [u8; 32]), Vec<DuplicateCandidate>> = BTreeMap::new();
    for (size, hash, path) in full_hashed {
        by_full
            .entry((size, *hash.as_bytes()))
            .or_default()
            .push(DuplicateCandidate { path, size });
    }

    by_full
        .into_values()
        .filter(|group| group.len() >= 2)
        .map(|mut group| {
            // Deterministic ordering: keep shortest path (then lexical order) as canonical original.
            group.sort_by(|a, b| {
                a.path
                    .as_os_str()
                    .len()
                    .cmp(&b.path.as_os_str().len())
                    .then_with(|| a.path.cmp(&b.path))
            });
            group
        })
        .collect()
}

fn partial_blake3(path: &Path, size: u64) -> std::io::Result<blake3::Hash> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; PARTIAL_CHUNK_BYTES];
    let head_read = file.read(&mut buf)?;
    hasher.update(&buf[..head_read]);

    if size > PARTIAL_CHUNK_BYTES as u64 {
        let tail_offset = size.saturating_sub(PARTIAL_CHUNK_BYTES as u64);
        file.seek(SeekFrom::Start(tail_offset))?;
        let tail_read = file.read(&mut buf)?;
        hasher.update(&buf[..tail_read]);
    }

    Ok(hasher.finalize())
}

fn full_blake3(path: &Path) -> std::io::Result<blake3::Hash> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

fn collect_scan_roots(ctx: &CleanContext<'_>, warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let downloads = ctx.home_dir.join("Downloads");
    if downloads.is_dir()
        && ctx
            .safety
            .validate_path(&downloads, Some(&ctx.home_dir))
            .is_ok()
    {
        roots.push(downloads);
    }

    for extra in &ctx.config.general.extra_scan_dirs {
        let p = PathBuf::from(extra);
        if !p.is_dir() {
            warnings.push(format!("Configured extra_scan_dir does not exist: {extra}"));
            continue;
        }
        if let Err(err) = ctx.safety.validate_path(&p, Some(&ctx.home_dir)) {
            warnings.push(format!("Skipped unsafe extra_scan_dir '{extra}': {err}"));
            continue;
        }
        if !roots.contains(&p) {
            roots.push(p);
        }
    }

    roots
}

fn has_installer_extension(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    STALE_DOWNLOAD_EXTENSIONS
        .iter()
        .any(|ext| name.ends_with(ext))
}
