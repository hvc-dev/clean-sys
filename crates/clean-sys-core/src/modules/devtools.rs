use crate::config::AppConfig;
use crate::error::CleanError;
use crate::fs_utils::path_size_bytes;
use crate::types::{CleanAction, CleanContext, CleanItem, CleanerModule, RiskTier, ScanSummary};

/// Cleans developer tool caches (Docker dangling/build cache, npm, pnpm, yarn, pip, uv, cargo, go, gradle).
pub struct DevToolsCleaner;

impl CleanerModule for DevToolsCleaner {
    fn id(&self) -> &'static str {
        "devtools"
    }

    fn display_name(&self) -> &'static str {
        "Developer Tool Caches"
    }

    fn default_tier(&self) -> RiskTier {
        RiskTier::Tier2Moderate
    }

    fn is_enabled(&self, config: &AppConfig) -> bool {
        config.modules.devtools
    }

    fn scan(&self, ctx: &CleanContext<'_>) -> Result<ScanSummary, CleanError> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        // 1. Local language & build tool caches inside $HOME (all regenerable caches, never source/bins).
        let dev_cache_dirs: &[(&str, &str, &str)] = &[
            ("npm", ".npm/_cacache", "npm package cache"),
            ("yarn", ".cache/yarn", "Yarn package cache"),
            ("pnpm", ".cache/pnpm", "pnpm metadata/cache"),
            ("pip", ".cache/pip", "pip wheel & HTTP cache"),
            ("uv", ".cache/uv", "uv package cache"),
            (
                "cargo-registry",
                ".cargo/registry/cache",
                "Cargo crate archive cache",
            ),
            ("cargo-git", ".cargo/git/db", "Cargo git repository cache"),
            ("go-build", ".cache/go-build", "Go compiler build cache"),
            ("gradle", ".gradle/caches", "Gradle build cache"),
        ];

        for (key, rel_path, label) in dev_cache_dirs {
            let target = ctx.home_dir.join(rel_path);
            if target.is_dir() {
                let size = path_size_bytes(&target);
                if size > 0 {
                    items.push(CleanItem {
                        id: format!("devtools:{key}"),
                        module: self.id().to_string(),
                        description: format!("{label}: {}", target.display()),
                        path: Some(target.clone()),
                        size_bytes: size,
                        tier: RiskTier::Tier2Moderate,
                        action: CleanAction::RemovePath { path: target },
                    });
                }
            }
        }

        // 2. Docker dangling images & build cache (never prunes volumes, containers, or tagged images).
        if ctx.runner.command_exists("docker") {
            // Query exact dangling (`<none>`) images size so reported bytes match `docker image prune -f`.
            match ctx.runner.run(
                "docker",
                &["images", "-f", "dangling=true", "--format", "{{.Size}}"],
            ) {
                Ok(out) if out.success => {
                    let (dangling_count, dangling_bytes) = parse_docker_dangling_sizes(&out.stdout);
                    if dangling_count > 0 {
                        items.push(CleanItem {
                            id: "devtools:docker-images".to_string(),
                            module: self.id().to_string(),
                            description: format!(
                                "Prune {dangling_count} dangling Docker image(s) (docker image prune -f)"
                            ),
                            path: None,
                            size_bytes: dangling_bytes,
                            tier: RiskTier::Tier2Moderate,
                            action: CleanAction::RunCommand {
                                program: "docker".to_string(),
                                args: vec![
                                    "image".to_string(),
                                    "prune".to_string(),
                                    "-f".to_string(),
                                ],
                                requires_root: false,
                            },
                        });
                    }
                }
                Ok(out) => {
                    if !out.stderr.trim().is_empty() {
                        warnings.push(format!(
                            "docker dangling images check skipped: {}",
                            out.stderr.trim()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!("docker images error: {err}"));
                }
            }

            // Query build cache reclaimable bytes from `docker system df`.
            match ctx.runner.run(
                "docker",
                &["system", "df", "--format", "{{.Type}}\\t{{.Reclaimable}}"],
            ) {
                Ok(out) if out.success => {
                    let df = parse_docker_reclaimable(&out.stdout);
                    if df.build_cache_bytes > 0 {
                        items.push(CleanItem {
                            id: "devtools:docker-builder".to_string(),
                            module: self.id().to_string(),
                            description: "Prune Docker build cache (docker builder prune -f)"
                                .to_string(),
                            path: None,
                            size_bytes: df.build_cache_bytes,
                            tier: RiskTier::Tier2Moderate,
                            action: CleanAction::RunCommand {
                                program: "docker".to_string(),
                                args: vec![
                                    "builder".to_string(),
                                    "prune".to_string(),
                                    "-f".to_string(),
                                ],
                                requires_root: false,
                            },
                        });
                    }
                }
                Ok(out) => {
                    if !out.stderr.trim().is_empty() {
                        warnings.push(format!("docker system df skipped: {}", out.stderr.trim()));
                    }
                }
                Err(err) => {
                    warnings.push(format!("docker system df error: {err}"));
                }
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

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DockerReclaimable {
    pub images_bytes: u64,
    pub build_cache_bytes: u64,
}

/// Parse `docker images -f dangling=true --format '{{.Size}}'` output into `(count, total_bytes)`.
pub fn parse_docker_dangling_sizes(stdout: &str) -> (usize, u64) {
    let mut count = 0usize;
    let mut total = 0u64;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(bytes) = parse_docker_size(trimmed) {
            count += 1;
            total = total.saturating_add(bytes);
        }
    }
    (count, total)
}

/// Parse `docker system df --format '{{.Type}}\t{{.Reclaimable}}'`.
pub fn parse_docker_reclaimable(stdout: &str) -> DockerReclaimable {
    let mut res = DockerReclaimable::default();
    for line in stdout.lines() {
        let Some((kind, reclaimable)) = line.split_once('\t') else {
            continue;
        };
        let size_token = reclaimable.split_whitespace().next().unwrap_or("");
        let bytes = parse_docker_size(size_token).unwrap_or(0);
        match kind.trim() {
            "Images" => res.images_bytes = bytes,
            "Build Cache" => res.build_cache_bytes = bytes,
            _ => {}
        }
    }
    res
}

fn parse_docker_size(token: &str) -> Option<u64> {
    let token = token.trim();
    if token.is_empty() || token == "0B" {
        return Some(0);
    }

    let units: &[(&str, f64)] = &[
        ("TB", 1e12),
        ("TiB", 1024_f64.powi(4)),
        ("GB", 1e9),
        ("GiB", 1024_f64.powi(3)),
        ("MB", 1e6),
        ("MiB", 1024_f64.powi(2)),
        ("kB", 1e3),
        ("KB", 1e3),
        ("KiB", 1024_f64),
        ("B", 1.0),
    ];

    for (suffix, mult) in units {
        if let Some(num) = token.strip_suffix(suffix) {
            let val: f64 = num.parse().ok()?;
            if val.is_finite() && val >= 0.0 {
                return Some((val * mult) as u64);
            }
            return None;
        }
    }
    None
}
