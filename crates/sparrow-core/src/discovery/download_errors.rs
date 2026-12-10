//! Download error reports of SharePoint and OneDrive. Downloading a folder from SharePoint or OneDrive in the
//! browser can leave files behind ("This file cannot be downloaded"). The zip then holds, beside the folders it
//! did download, `___All_Errors.txt` (a numbered list of the files and folders it did not download, relative to
//! the zip's top folder) and a mirror tree `__<folder>` with one `<name>_Error.txt` stub per missing file or
//! folder. The mirror is never evidence; the missing paths are evidence the collector wrote but the case lacks.

use crate::discovery::files::is_os_junk;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The report SharePoint/OneDrive writes at the top of a download with errors.
pub const REPORT_NAME: &str = "___All_Errors.txt";

/// Suffix of a mirror stub: `<name>_Error.txt` stands for the missing `<name>`.
pub const STUB_SUFFIX: &str = "_Error.txt";

/// A file or folder of a collection that a download error report lists as not downloaded.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct NotDownloaded {
    /// Path relative to the collection root, components joined with `/` (as `CollectionFile::rel`); empty when
    /// the root itself is listed. A listed folder may still hold files that did download.
    pub rel_path: String,
    /// The report or the mirror stub that lists it.
    pub reported_in: String,
}

/// A `__<name>` folder beside a `___All_Errors.txt` report or beside the `<name>` folder it mirrors, holding only
/// download error stubs (and OS junk), at least one, and folders that are not empty: the mirror tree of a download error report.
/// Never a collection. The cheap sibling check comes first, so an ordinary `__` folder is not walked.
pub fn is_error_mirror(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(original) = name.strip_prefix("__").filter(|o| !o.is_empty()) else {
        return false;
    };
    let Some(parent) = dir.parent() else {
        return false;
    };
    if !parent.join(REPORT_NAME).is_file() && !parent.join(original).is_dir() {
        return false;
    }
    let mut stubs = 0usize;
    for entry in walkdir::WalkDir::new(dir).min_depth(1) {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_type().is_dir() {
            // A mirror folder exists only to hold stubs: an empty one (a run folder that found nothing) is a
            // collection's, not a mirror's.
            let holds_something = std::fs::read_dir(entry.path()).is_ok_and(|mut it| {
                it.any(|e| e.is_ok_and(|e| !is_os_junk(&e.file_name().to_string_lossy())))
            });
            if !holds_something {
                return false;
            }
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if is_os_junk(&name) {
            continue;
        }
        if !name.ends_with(STUB_SUFFIX) || name.len() == STUB_SUFFIX.len() {
            return false;
        }
        stubs += 1;
    }
    stubs > 0
}

/// True when `dir` holds a download error report or a mirror tree.
pub fn has_report(dir: &Path) -> bool {
    dir.join(REPORT_NAME).is_file() || !mirrors(dir).is_empty()
}

fn mirrors(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir() && is_error_mirror(p))
        .collect();
    out.sort();
    out
}

/// One listed path, relative to the report's folder, and where it was listed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listed {
    pub rel_path: String,
    pub reported_in: String,
}

/// The numbered entries of a `___All_Errors.txt` text (`<n>. <path>`), as written but trimmed.
pub fn parse_report(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let (num, rest) = line.split_once(". ")?;
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            // Separators as the collection paths write them (`/`), whatever the report used.
            let path = rest.trim().replace('\\', "/");
            let path = path.trim_end_matches('/');
            (!path.is_empty()).then(|| path.to_string())
        })
        .collect()
}

/// Every path the report in `dir` and its mirror trees list as not downloaded, relative to `dir`, each once (the
/// report's listing first). Unreadable reports and stubs are skipped.
pub fn listed_in(dir: &Path) -> Vec<Listed> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let report = dir.join(REPORT_NAME);
    if let Ok(bytes) = std::fs::read(&report) {
        let text = String::from_utf8_lossy(&bytes);
        let text = text.trim_start_matches('\u{feff}');
        for rel in parse_report(text) {
            if seen.insert(rel.clone()) {
                out.push(Listed {
                    rel_path: rel,
                    reported_in: report.display().to_string(),
                });
            }
        }
    }
    for mirror in mirrors(dir) {
        let Some(name) = mirror.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let original = &name[2..];
        for entry in walkdir::WalkDir::new(&mirror)
            .min_depth(1)
            .sort_by_file_name()
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&mirror) else {
                continue;
            };
            let parts: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let Some((last, parents)) = parts.split_last() else {
                continue;
            };
            if is_os_junk(last) {
                continue;
            }
            let Some(stem) = last.strip_suffix(STUB_SUFFIX) else {
                continue;
            };
            let mut path = vec![original.to_string()];
            path.extend(parents.iter().cloned());
            path.push(stem.to_string());
            let rel = path.join("/");
            if seen.insert(rel.clone()) {
                out.push(Listed {
                    rel_path: rel,
                    reported_in: entry.path().display().to_string(),
                });
            }
        }
    }
    out
}

/// `path` relative to `base`, components joined with `/`; None when `path` is not under `base`.
fn rel_under(base: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(base).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// The listed paths (relative to `report_dir`) that fall in the collection at `root`, relative to that root.
/// Both paths are compared canonicalized.
pub fn for_root(report_dir: &Path, listed: &[Listed], root: &Path) -> Vec<NotDownloaded> {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let Some(root_rel) = rel_under(&canon(report_dir), &canon(root)) else {
        return Vec::new();
    };
    let mut out: Vec<NotDownloaded> = listed
        .iter()
        .filter_map(|l| {
            let rel = if root_rel.is_empty() {
                l.rel_path.clone()
            } else if l.rel_path == root_rel {
                String::new()
            } else {
                l.rel_path
                    .strip_prefix(&format!("{root_rel}/"))?
                    .to_string()
            };
            Some(NotDownloaded {
                rel_path: rel,
                reported_in: l.reported_in.clone(),
            })
        })
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_numbered_entries_only() {
        let text = "CorrelationId: 0000\nUTC DateTime: 12/09/2026 18:06:34\n\n\
                    The following files/folders have not been downloaded\n\
                    0. Top/T_1/Users\n1. Top/T_1/Audit logs/EntraID/run/20261105195615-AuditLogs.json\n\
                    12. Top/T_1/MFA/\n13. Top\\T_1\\Rules\\\nnot. a path\n";
        assert_eq!(
            parse_report(text),
            vec![
                "Top/T_1/Users",
                "Top/T_1/Audit logs/EntraID/run/20261105195615-AuditLogs.json",
                "Top/T_1/MFA",
                "Top/T_1/Rules",
            ]
        );
    }
}
