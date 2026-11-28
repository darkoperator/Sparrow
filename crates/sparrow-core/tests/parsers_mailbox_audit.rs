use serde_json::{Value, json};
use sparrow_core::Case;
use sparrow_core::fixtures::{self, csv_line};
use sparrow_core::ingest::parser::ParserRegistry;
use sparrow_core::ingest::{FileReport, FileStatus, IngestOptions, IngestReport, ingest_path};
use std::path::{Path, PathBuf};

const BOB: &str = "bob@contoso.example";

fn capture(base: &Path) -> PathBuf {
    let root = base.join("cap");
    fixtures::write(&root, "Hawk.log", fixtures::HAWK_LOG.as_bytes());
    root
}

fn ingest(base: &Path) -> (Case, IngestReport) {
    let mut case = Case::in_memory().unwrap();
    let report = ingest_path(
        &mut case,
        base,
        &ParserRegistry::builtin(),
        &IngestOptions::default(),
    )
    .unwrap();
    (case, report)
}

fn row<'r>(report: &'r IngestReport, rel: &str) -> &'r FileReport {
    report
        .collections
        .iter()
        .flat_map(|c| &c.files)
        .find(|f| f.rel_path == rel)
        .unwrap_or_else(|| panic!("no report row for {rel}"))
}

fn count(case: &Case, sql: &str) -> i64 {
    case.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

fn text(case: &Case, sql: &str) -> String {
    case.conn().query_row(sql, [], |r| r.get(0)).unwrap()
}

fn hard_delete() -> Value {
    json!({
        "Operation": "HardDelete", "OperationResult": "Succeeded", "LogonType": "Owner",
        "ExternalAccess": false, "FolderPathName": "\\Deleted Items",
        "ClientInfoString": "Client=OWA;Mozilla/5.0", "ClientIPAddress": "203.0.113.10",
        "ClientIP": "203.0.113.10:51000", "MailboxOwnerUPN": "Bob@contoso.example",
        "MailboxGuid": "99999999-9999-4999-8999-999999999999", "LogonUserDisplayName": "Bob",
        "LogonUserSid": "S-1-5-21-1-2-3-1001",
        "SourceItems": [{"Id": "RgAAAA1", "Subject": "Invoice 42",
                         "InternetMessageId": "<m1@fabrikam.example>", "FolderPathName": "\\Inbox"}],
        "ItemSubject": null, "SessionId": "s-1", "LastAccessed": "/Date(1788426000000)/",
        "Identity": {"x": 1}, "IsValid": true, "ObjectState": "Unchanged"
    })
}

fn send_as() -> Value {
    json!({
        "Operation": "SendAs", "OperationResult": "Succeeded", "LogonType": "Delegate",
        "ClientIPAddress": "198.51.100.7", "MailboxOwnerUPN": "Bob@contoso.example",
        "MailboxGuid": "99999999-9999-4999-8999-999999999999", "LogonUserDisplayName": "Mallory",
        "LogonUserSid": "S-1-5-21-1-2-3-1002", "ItemSubject": "Updated bank details",
        "ItemInternetMessageId": "<m2@contoso.example>", "SessionId": "s-2",
        "LastAccessed": "/Date(1788426060000)/"
    })
}

fn json_rel() -> String {
    format!("{BOB}/Exchange_Mailbox_Audit_{BOB}.json")
}

fn write_json(root: &Path, records: &[Value]) {
    fixtures::write(
        root,
        &json_rel(),
        &fixtures::utf16le_bom(&fixtures::ps51_dates(&fixtures::ps_json(&json!(records)))),
    );
}

#[test]
fn mailbox_audit_records_load_with_items_and_client() {
    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(&root, &[hard_delete(), send_as(), hard_delete()]);
    let (case, report) = ingest(dir.path());
    assert!(!report.has_errors(), "{report:#?}");
    let f = row(&report, &json_rel());
    assert_eq!((f.records_loaded, f.records_duplicate), (2, 1));
    assert_eq!(
        text(
            &case,
            "SELECT mailbox_upn || '|' || mailbox_guid || '|' || operation_result || '|' || logon_type || '|' ||
                    logon_user || '|' || client_ip || '|' || client_info || '|' || folder_path || '|' ||
                    array_to_string(subjects, ',') || '|' || array_to_string(internet_message_ids, ',') || '|' ||
                    external_access || '|' || time_tz_assumed || '|' || epoch(event_time)::BIGINT
             FROM mailbox_audit_legacy WHERE operation = 'HardDelete'"
        ),
        "bob@contoso.example|99999999-9999-4999-8999-999999999999|Succeeded|Owner|Bob|203.0.113.10|Client=OWA;Mozilla/5.0|\\Deleted Items|Invoice 42|<m1@fabrikam.example>|false|false|1788426000"
    );
    assert_eq!(
        text(
            &case,
            "SELECT array_to_string(subjects, ',') || '|' || array_to_string(internet_message_ids, ',')
             FROM mailbox_audit_legacy WHERE operation = 'SendAs'"
        ),
        "Updated bank details|<m2@contoso.example>"
    );
}

#[test]
fn csv_twin_is_superseded_and_a_lone_csv_keeps_what_it_can() {
    let csv = csv_line(&[
        "Operation",
        "OperationResult",
        "LogonType",
        "ClientIPAddress",
        "MailboxOwnerUPN",
        "SourceItems",
        "LastAccessed",
    ]) + &csv_line(&[
        "HardDelete",
        "Succeeded",
        "Owner",
        "203.0.113.10",
        BOB,
        "System.Object[]",
        "9/14/2026 9:00:00 AM",
    ]);
    let csv_rel = format!("{BOB}/Exchange_Mailbox_Audit_{BOB}.csv");

    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(&root, &[hard_delete()]);
    fixtures::write(&root, &csv_rel, &fixtures::utf8_bom(&csv));
    let (_case, report) = ingest(dir.path());
    assert_eq!(row(&report, &csv_rel).status, FileStatus::SkippedSuperseded);

    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    fixtures::write(&root, &csv_rel, &fixtures::utf8_bom(&csv));
    let (case, report) = ingest(dir.path());
    let f = row(&report, &csv_rel);
    assert_eq!(
        (f.status, f.records_loaded),
        (FileStatus::Parsed, 1),
        "{f:#?}"
    );
    assert_eq!(
        count(
            &case,
            "SELECT count(*) FROM mailbox_audit_legacy WHERE subjects IS NULL AND time_tz_assumed
               AND epoch(event_time)::BIGINT = 1789376400"
        ),
        1
    );
}

#[test]
fn mailbox_comes_from_the_folder_when_the_record_has_none() {
    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(
        &root,
        &[
            json!({"Operation": "HardDelete", "LogonType": "Owner", "LastAccessed": "/Date(1788336000000)/"}),
        ],
    );
    let (case, report) = ingest(dir.path());
    assert!(!report.has_errors(), "{report:#?}");
    assert_eq!(
        text(&case, "SELECT mailbox_upn FROM mailbox_audit_legacy"),
        BOB
    );
}

#[test]
fn record_without_a_time_is_a_parse_error_and_other_shapes_are_not_supported() {
    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    let mut no_time = send_as();
    no_time["LastAccessed"] = Value::Null;
    write_json(&root, &[hard_delete(), no_time]);
    let (_case, report) = ingest(dir.path());
    let f = row(&report, &json_rel());
    assert_eq!((f.records_loaded, f.records_error), (1, 1));

    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(&root, &[json!({"Foo": 1})]);
    let (_case, report) = ingest(dir.path());
    assert_eq!(row(&report, &json_rel()).status, FileStatus::NotSupported);
}

fn lists_of(case: &Case, operation: &str) -> (String, String, Option<bool>) {
    case.conn()
        .query_row(
            &format!(
                "SELECT CAST(internet_message_ids AS VARCHAR), CAST(subjects AS VARCHAR), items_paired
                 FROM mailbox_audit_legacy WHERE operation = '{operation}'"
            ),
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

fn ingest_one(rec: Value) -> Case {
    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(&root, &[rec]);
    let (case, report) = ingest(dir.path());
    assert!(!report.has_errors(), "{report:#?}");
    case
}

fn source_items(operation: &str, items: Value) -> Value {
    json!({
        "Operation": operation, "OperationResult": "Succeeded", "LogonType": "Owner",
        "ClientIPAddress": "203.0.113.10", "MailboxOwnerUPN": "Bob@contoso.example",
        "SourceItems": items, "LastAccessed": "/Date(1788426000000)/"
    })
}

#[test]
fn source_items_stay_paired() {
    let case = ingest_one(source_items(
        "HardDelete",
        json!([
            {"InternetMessageId": "<a@x>", "Subject": "S1"},
            {"Subject": "S2"},
            {"InternetMessageId": "<c@x>"}
        ]),
    ));
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<a@x>, NULL, <c@x>]".to_string(),
            "[S1, S2, NULL]".to_string(),
            Some(true)
        )
    );
    // Real NULL elements: not the text "null", not empty strings.
    assert_eq!(
        count(
            &case,
            "SELECT count(*) FROM mailbox_audit_legacy WHERE internet_message_ids[2] IS NULL
               AND subjects[3] IS NULL AND subjects[2] = 'S2' AND internet_message_ids[3] = '<c@x>'
               AND len(internet_message_ids) = 3 AND len(subjects) = 3
               AND NOT list_contains(internet_message_ids, 'null') AND NOT list_contains(subjects, 'null')
               AND NOT list_contains(subjects, '') AND NOT list_contains(internet_message_ids, '')"
        ),
        1
    );
}

#[test]
fn repeated_subjects_stay_paired() {
    let case = ingest_one(source_items(
        "HardDelete",
        json!([
            {"InternetMessageId": "<a@x>", "Subject": "RE"},
            {"InternetMessageId": "<b@x>", "Subject": "RE"}
        ]),
    ));
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<a@x>, <b@x>]".to_string(),
            "[RE, RE]".to_string(),
            Some(true)
        )
    );
}

#[test]
fn the_direct_item_comes_first_and_identical_pairs_collapse() {
    let mut rec = source_items(
        "SendAs",
        json!([
            {"InternetMessageId": "<d@x>", "Subject": "Direct"},
            {"InternetMessageId": "<e@x>", "Subject": "Direct"}
        ]),
    );
    rec["ItemInternetMessageId"] = json!("<d@x>");
    rec["ItemSubject"] = json!("Direct");
    let case = ingest_one(rec);
    assert_eq!(
        lists_of(&case, "SendAs"),
        (
            "[<d@x>, <e@x>]".to_string(),
            "[Direct, Direct]".to_string(),
            Some(true)
        )
    );
}

#[test]
fn the_list_text_fallback_is_flagged_unpaired() {
    let mut rec = source_items("HardDelete", json!(null));
    rec["SourceItemSubjectsList"] = json!("Only subject");
    rec["SourceItemInternetMessageIdsList"] = json!("<z@x>");
    let case = ingest_one(rec);
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<z@x>]".to_string(),
            "[Only subject]".to_string(),
            Some(false)
        )
    );
}

fn ingest_into(case: &mut Case, base: &Path) {
    let report = ingest_path(
        case,
        base,
        &ParserRegistry::builtin(),
        &IngestOptions::default(),
    )
    .unwrap();
    assert!(!report.has_errors(), "{report:#?}");
}

/// A second capture holding the same record plus an unrelated one, so the file's bytes differ and it is parsed again.
fn reingest(case: &mut Case, rec: Value) {
    let dir = tempfile::tempdir().unwrap();
    let root = capture(dir.path());
    write_json(&root, &[rec, send_as()]);
    ingest_into(case, dir.path());
}

fn three_entries() -> Value {
    source_items(
        "HardDelete",
        json!([
            {"InternetMessageId": "<a@x>", "Subject": "S1"},
            {"Subject": "S2"},
            {"InternetMessageId": "<c@x>"}
        ]),
    )
}

#[test]
fn reingesting_a_legacy_record_into_an_old_row_pairs_all_three_columns() {
    let mut case = ingest_one(three_entries());
    // Make the row look as an older build wrote it: unpaired flag, lists skipped the missing fields.
    case.conn()
        .execute_batch(
            "UPDATE mailbox_audit_legacy SET items_paired = NULL, subjects = ['S1', 'S2'],
               internet_message_ids = ['<a@x>', '<c@x>'] WHERE operation = 'HardDelete'",
        )
        .unwrap();
    reingest(&mut case, three_entries());
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<a@x>, NULL, <c@x>]".to_string(),
            "[S1, S2, NULL]".to_string(),
            Some(true)
        )
    );
}

#[test]
fn a_paired_row_is_not_overwritten_by_fill_missing() {
    let mut case = ingest_one(three_entries());
    case.conn()
        .execute_batch(
            "UPDATE mailbox_audit_legacy SET subjects = ['kept', 'kept', 'kept']
             WHERE operation = 'HardDelete'",
        )
        .unwrap();
    reingest(&mut case, three_entries());
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<a@x>, NULL, <c@x>]".to_string(),
            "[kept, kept, kept]".to_string(),
            Some(true)
        )
    );
}

#[test]
fn a_stored_false_row_is_upgraded_by_a_paired_copy() {
    let mut case = ingest_one(three_entries());
    case.conn()
        .execute_batch(
            "UPDATE mailbox_audit_legacy SET items_paired = FALSE, subjects = ['old'],
               internet_message_ids = ['<old@x>'] WHERE operation = 'HardDelete'",
        )
        .unwrap();
    reingest(&mut case, three_entries());
    assert_eq!(
        lists_of(&case, "HardDelete"),
        (
            "[<a@x>, NULL, <c@x>]".to_string(),
            "[S1, S2, NULL]".to_string(),
            Some(true)
        )
    );
}

#[test]
fn an_unpaired_row_is_not_given_a_flag_alone() {
    let mut case = ingest_one(three_entries());
    case.conn()
        .execute_batch(
            "UPDATE mailbox_audit_legacy SET items_paired = NULL WHERE operation = 'HardDelete'",
        )
        .unwrap();
    // Incoming copy is unpaired (text fallback): the stored NULL stays NULL.
    let mut rec = source_items("HardDelete", json!(null));
    rec["SourceItemSubjectsList"] = json!("Other");
    rec["LastAccessed"] = json!("/Date(1788426000000)/");
    reingest(&mut case, rec);
    assert_eq!(
        lists_of(&case, "HardDelete").2,
        None,
        "items_paired must stay NULL"
    );
}
