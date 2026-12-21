pub mod apps;
pub mod apt;
pub mod browser;
pub mod cache;
pub mod devtools;
pub mod files;
pub mod flatpak;
pub mod journal;
pub mod snap;
pub mod temp;
pub mod trash;

use crate::types::CleanerModule;

/// Return all built-in cleanup modules in recommended scan order.
pub fn default_modules() -> Vec<Box<dyn CleanerModule>> {
    vec![
        Box::new(cache::CacheCleaner),
        Box::new(browser::BrowserCacheCleaner),
        Box::new(trash::TrashCleaner::new()),
        Box::new(temp::TempCleaner::new()),
        Box::new(journal::JournalCleaner),
        Box::new(apt::AptCleaner::new()),
        Box::new(snap::SnapCleaner::new()),
        Box::new(flatpak::FlatpakCleaner::new()),
        Box::new(devtools::DevToolsCleaner),
        Box::new(files::FileScanner::new()),
        Box::new(apps::UnusedAppAnalyzer::new()),
    ]
}
