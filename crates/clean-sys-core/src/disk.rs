use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sysinfo::Disks;

/// Space utilization summary for a mounted disk partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_percent: u8,
}

/// Alert emitted when a monitored partition drops below the configured free percentage threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskAlert {
    pub mount_point: String,
    pub available_bytes: u64,
    pub free_percent: u8,
    pub threshold_percent: u8,
}

/// Return alerts for any partition whose `free_percent` is strictly below `threshold_percent`.
pub fn check_disk_thresholds(disks: &[DiskUsage], threshold_percent: u8) -> Vec<DiskAlert> {
    disks
        .iter()
        .filter(|d| d.free_percent < threshold_percent)
        .map(|d| DiskAlert {
            mount_point: d.mount_point.clone(),
            available_bytes: d.available_bytes,
            free_percent: d.free_percent,
            threshold_percent,
        })
        .collect()
}

/// Inspect primary mounted partitions (`/` and `/home` if distinct) without unsafe code.
pub fn get_primary_disk_usage() -> Vec<DiskUsage> {
    let disks = Disks::new_with_refreshed_list();
    extract_primary_disk_usage(
        disks
            .list()
            .iter()
            .map(|d| (d.mount_point(), d.total_space(), d.available_space())),
    )
}

/// Pure helper extracting `/` and `/home` usage from `(mount_point, total, available)` pairs.
pub fn extract_primary_disk_usage<'a, I>(entries: I) -> Vec<DiskUsage>
where
    I: IntoIterator<Item = (&'a Path, u64, u64)>,
{
    let mut seen_mounts = HashSet::new();
    let mut result = Vec::new();

    for (mount, total, available) in entries {
        let mount_str = mount.to_string_lossy();
        if (mount_str == "/" || mount_str == "/home")
            && total > 0
            && seen_mounts.insert(mount_str.to_string())
        {
            let free_pct = ((available as f64 / total as f64) * 100.0).round() as u8;
            result.push(DiskUsage {
                mount_point: mount_str.into_owned(),
                total_bytes: total,
                available_bytes: available,
                free_percent: free_pct.min(100),
            });
        }
    }

    result.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    result
}
