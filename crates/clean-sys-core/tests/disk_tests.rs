#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use clean_sys_core::extract_primary_disk_usage;

#[test]
fn extracts_root_and_home_deduplicated_with_free_percentage() {
    let entries = [
        (Path::new("/"), 1000, 200),
        (Path::new("/"), 1000, 200), // duplicate bind/overlay mount
        (Path::new("/boot/efi"), 500, 400),
        (Path::new("/home"), 2000, 1000),
    ];

    let disks = extract_primary_disk_usage(entries);
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].mount_point, "/");
    assert_eq!(disks[0].free_percent, 20);
    assert_eq!(disks[1].mount_point, "/home");
    assert_eq!(disks[1].free_percent, 50);
}
