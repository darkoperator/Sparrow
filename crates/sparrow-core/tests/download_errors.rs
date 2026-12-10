//! A Microsoft-Extractor-Suite collection downloaded from SharePoint/OneDrive with errors: the `___All_Errors.txt`
//! report and the `__<folder>` mirror of `_Error.txt` stubs. The mirror is never a collection; the paths they list
//! land in `not_downloaded` and make the evidence they hold partial. Synthetic tree (fixtures::invictus).

use chrono::{DateTime, TimeZone, Utc};
use sparrow_core::Case;
use sparrow_core::discovery::download_errors::is_error_mirror;
use sparrow_core::discovery::{Tool, discover_collections};
use sparrow_core::fixtures::invictus::{AUDIT_PAGE, INVICTUS_ROOT, invictus_output_tree};
use sparrow_core::fixtures::write;
use sparrow_core::ingest::parser::ParserRegistry;
use sparrow_core::ingest::{IngestOptions, ingest_path};
use sparrow_core::profile::availability::{AvailabilityRow, compute};
use sparrow_core::profile::{ProfileOptions, refresh};
use std::path::{Path, PathBuf};

/// A page of the fixture's audit run that the download left behind.
const MISSING_PAGE: &str = "EntraID/20260910-100200-AuditLogs/20260910100299-AuditLogs.json";

/// `<base>/Download/INV_OUTPUT` with a report listing the audit run folder, a page of it, `Users` (which did
/// download: the fixture has a Users export) and `Rules` (an empty run folder in the fixture); the mirror alone
/// lists `MFA`. AppleDouble files beside the stubs, as an exFAT drive leaves them.
fn downloaded_with_errors(base: &Path) -> PathBuf {
    let top = base.join("Download");
    invictus_output_tree(&top);
    let report = format!(
        "CorrelationId: 00000000-0000-4000-8000-000000000000\r\nUTC DateTime: 09/12/2026 18:06:34\r\n\r\n\
         The following files/folders have not been downloaded\r\n\
         0. {INVICTUS_ROOT}/EntraID/20260910-100200-AuditLogs\r\n\
         1. {INVICTUS_ROOT}/{MISSING_PAGE}\r\n\
         2. {INVICTUS_ROOT}/Users\r\n\
         3. {INVICTUS_ROOT}/Rules\r\n"
    );
    write(&top, "___All_Errors.txt", report.as_bytes());
    let stub = b"This file cannot be downloaded. \r\n\r\nExceptionType: WebException. \r\n";
    let mirror = format!("__{INVICTUS_ROOT}");
    write(&top, &format!("{mirror}/Users_Error.txt"), stub);
    write(&top, &format!("{mirror}/Rules_Error.txt"), stub);
    write(&top, &format!("{mirror}/MFA_Error.txt"), stub);
    write(
        &top,
        &format!("{mirror}/._MFA_Error.txt"),
        b"\0\x05\x16\x07",
    );
    write(&top, &format!("{mirror}/{MISSING_PAGE}_Error.txt"), stub);
    write(
        &top,
        &format!("{mirror}/EntraID/20260910-100200-AuditLogs_Error.txt"),
        stub,
    );
    top
}

fn listed(top: &Path) -> Vec<String> {
    let found = discover_collections(top).unwrap();
    assert_eq!(found.len(), 1, "the mirror is not a collection: {found:?}");
    assert_eq!(found[0].tool, Tool::Invictus);
    found[0]
        .not_downloaded
        .iter()
        .map(|n| n.rel_path.clone())
        .collect()
}

#[test]
fn the_mirror_is_skipped_and_its_paths_join_the_report() {
    let tmp = tempfile::tempdir().unwrap();
    let top = downloaded_with_errors(tmp.path());
    assert_eq!(
        listed(&top),
        vec![
            "EntraID/20260910-100200-AuditLogs",
            MISSING_PAGE,
            "MFA",
            "Rules",
            "Users",
        ]
    );
    // From the collection folder itself, the report above it still counts.
    assert_eq!(listed(&top.join(INVICTUS_ROOT)).len(), 5);
}

#[test]
fn the_mirror_alone_holds_no_collection() {
    let tmp = tempfile::tempdir().unwrap();
    let top = downloaded_with_errors(tmp.path());
    assert!(
        discover_collections(&top.join(format!("__{INVICTUS_ROOT}")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_double_underscore_folder_that_mirrors_nothing_is_a_collection() {
    // No report beside it and no `Output` folder: an ordinary folder that happens to hold an `_Error.txt` file.
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("__Output");
    invictus_output_tree(&base);
    write(&base, "Foo_Error.txt", b"diagnostic");
    let found = discover_collections(tmp.path()).unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].not_downloaded.is_empty());
}

#[test]
fn an_empty_run_folder_is_never_part_of_a_mirror() {
    // Beside `Output`, so the cheap check passes: the empty run folder still shows a collection's layout.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("Output")).unwrap();
    let dir = tmp.path().join("__Output");
    std::fs::create_dir_all(dir.join("Users/20260910-110000")).unwrap();
    write(&dir, "Foo_Error.txt", b"diagnostic");
    assert!(!is_error_mirror(&dir));
    // The same folder without the empty run folder reads as a mirror.
    std::fs::remove_dir_all(dir.join("Users")).unwrap();
    assert!(is_error_mirror(&dir));
}

#[test]
fn a_download_without_a_report_lists_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = invictus_output_tree(tmp.path());
    let found = discover_collections(&root).unwrap();
    assert_eq!(found.len(), 1);
    assert!(found[0].not_downloaded.is_empty());
}

fn as_of() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 25, 0, 0, 0).unwrap()
}

fn availability(case: &mut Case) -> Vec<AvailabilityRow> {
    refresh(
        case,
        &ProfileOptions {
            as_of: Some(as_of()),
            ..Default::default()
        },
    )
    .unwrap();
    compute(case.conn(), as_of()).unwrap()
}

fn row<'a>(rows: &'a [AvailabilityRow], evidence: &str) -> &'a AvailabilityRow {
    rows.iter()
        .find(|r| r.evidence == evidence)
        .unwrap_or_else(|| panic!("no row for {evidence}"))
}

#[test]
fn not_downloaded_evidence_is_partial_with_a_download_again_remedy() {
    let tmp = tempfile::tempdir().unwrap();
    let top = downloaded_with_errors(tmp.path());
    let mut case = Case::in_memory().unwrap();
    let report = ingest_path(
        &mut case,
        &top,
        &ParserRegistry::builtin(),
        &IngestOptions::default(),
    )
    .unwrap();
    assert_eq!(report.collections.len(), 1);
    assert_eq!(report.collections[0].not_downloaded.len(), 5);
    let stored: i64 = case
        .conn()
        .query_row("SELECT count(*) FROM not_downloaded", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, 5);

    let rows = availability(&mut case);
    let audits = row(&rows, "directory_audits");
    assert!(audits.rows > 0, "the page that downloaded loaded");
    assert_eq!(audits.status, "partial", "{audits:?}");
    assert!(
        audits.reason.contains(
            "2 files or folders not downloaded: the SharePoint/OneDrive download error report \
             (___All_Errors.txt) lists EntraID/20260910-100200-AuditLogs (1 listed inside it)"
        ),
        "{}",
        audits.reason
    );
    let remedy = audits.remediation.as_deref().unwrap();
    assert!(
        remedy.starts_with("SharePoint/OneDrive: download again EntraID/20260910-100200-AuditLogs"),
        "{remedy}"
    );

    // Rules: an empty run folder used to read "the collector ran and returned no records".
    let rules = row(&rows, "inbox_rules");
    assert_eq!(rules.status, "partial", "{rules:?}");
    assert!(rules.reason.contains("lists Rules"), "{}", rules.reason);
    // Listed only by its mirror stub.
    assert_eq!(row(&rows, "mfa_registration").status, "partial");
    // Users came down after all (the folder holds files and nothing listed under it is missing).
    let users = row(&rows, "users");
    assert!(!users.reason.contains("not downloaded"), "{users:?}");
    // Sign-ins are not listed.
    assert!(!row(&rows, "signins").reason.contains("not downloaded"));
}

#[test]
fn a_file_put_back_is_no_longer_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let top = downloaded_with_errors(tmp.path());
    let root = top.join(INVICTUS_ROOT);
    // The missing page downloaded again into place (a copy of the page that did come down).
    let page = std::fs::read(root.join(AUDIT_PAGE)).unwrap();
    write(&root, MISSING_PAGE, &page);
    let mut case = Case::in_memory().unwrap();
    ingest_path(
        &mut case,
        &top,
        &ParserRegistry::builtin(),
        &IngestOptions::default(),
    )
    .unwrap();
    let rows = availability(&mut case);
    let audits = row(&rows, "directory_audits");
    assert!(
        !audits.reason.contains("not downloaded"),
        "the page is back and the run folder now holds everything listed in it: {audits:?}"
    );
    assert_eq!(row(&rows, "inbox_rules").status, "partial");
}
