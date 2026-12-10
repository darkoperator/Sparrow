//! The built-in notebook: thirteen titled queries that run on any case, empty or not.

#[path = "common/synth.rs"]
mod synth;

use sparrow_core::Case;
use sparrow_core::case::notebooks::{builtin, placeholders, title};
use sparrow_core::case::query;
use sparrow_synth::options::PsEdition;

/// `sql` with `[account]` as `account` and `[ip]` as `ip`.
fn filled(sql: &str, account: &str, ip: &str) -> String {
    sql.replace("[account]", account).replace("[ip]", ip)
}

#[test]
fn there_are_thirteen_with_titles_and_unique_ids() {
    let qs = builtin::queries();
    assert_eq!(qs.len(), 13);
    let mut ids: Vec<&str> = qs.iter().map(|q| q.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 13);
    for q in qs {
        assert!(q.id.starts_with("builtin:"), "{}", q.id);
        let t = title(q.sql);
        assert!(!t.is_empty() && t != "(untitled)", "{}", q.id);
        let p = placeholders(q.sql);
        match q.id {
            "builtin:signins-by-country" => assert_eq!(p, ["account"]),
            "builtin:what-an-ip-touched" => assert_eq!(p, ["ip"]),
            _ => assert!(p.is_empty(), "{}: {p:?}", q.id),
        }
    }
}

#[test]
fn every_builtin_runs_on_an_empty_case() {
    let dir = tempfile::tempdir().unwrap();
    let c = Case::create_or_open(&dir.path().join("case.duckdb")).unwrap();
    c.lock_down().unwrap();
    for q in builtin::queries() {
        let r = query::run_on(&c, &filled(q.sql, "*", "203.0.113.7"), 100, 0);
        assert!(r.is_ok(), "{}: {:?}", q.id, r.err());
    }
}

#[test]
fn every_builtin_runs_on_a_synthetic_case() {
    let g = synth::builtin_detected("bec-aitm", PsEdition::Ps7);
    let ip: String = g
        .case
        .conn()
        .query_row(
            "SELECT ip FROM events WHERE ip IS NOT NULL GROUP BY ip ORDER BY count(*) DESC, ip LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    g.case.lock_down().unwrap();
    for q in builtin::queries() {
        let r = query::run_on(&g.case, &filled(q.sql, "*", &ip), 100, 0);
        let r = r.unwrap_or_else(|e| panic!("{}: {e}", q.id));
        if q.id == "builtin:searches-run" {
            // The scenario's attacker searches the mailbox and SharePoint from the replay IP.
            let text = format!("{:?}", r.rows);
            for want in ["invoice payment wire transfer", "bank details"] {
                assert!(text.contains(want), "{} misses {want}: {text}", q.id);
            }
        }
        if matches!(
            q.id,
            "builtin:signins-by-country"
                | "builtin:operations-by-workload"
                | "builtin:what-an-ip-touched"
                | "builtin:searches-run"
        ) {
            assert!(!r.rows.is_empty(), "{} found nothing", q.id);
        }
    }
}

/// A Purview audit export holding one record of each kind of search, ingested and profiled.
fn searches_case(dir: &std::path::Path) -> Case {
    use serde_json::json;
    use sparrow_core::fixtures::{ual, write};
    use sparrow_core::ingest::parser::ParserRegistry;
    use sparrow_core::ingest::{IngestOptions, ingest_path};
    use sparrow_core::profile::{ProfileOptions, refresh};
    let rec = |id: &str, t: &str, rt: i64, op: &str, wl: &str, extra: serde_json::Value| {
        let mut a = json!({
            "CreationTime": t, "Id": id, "Operation": op, "OrganizationId": ual::ORG_ID, "RecordType": rt,
            "UserType": 0, "Version": 1, "Workload": wl, "ClientIP": "203.0.113.66",
            "UserId": "mallory@contoso.example"
        });
        a.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        ual::purview_row(&format!("{t}.0000000Z"), &a)
    };
    let rows = [
        rec(
            "c1000000-0000-4000-8000-000000000001",
            "2026-09-02T10:00:00",
            57,
            "SearchQueryInitiatedSharePoint",
            "SharePoint",
            json!({"QueryText": "bank details"}),
        ),
        rec(
            "c1000000-0000-4000-8000-000000000002",
            "2026-09-02T10:05:00",
            24,
            "PurviewSearchUpdated",
            "SecurityComplianceCenter",
            json!({"QueryText": "payroll OR \"wire instructions\"", "DataSources": ["cfo@contoso.example"]}),
        ),
        rec(
            "c1000000-0000-4000-8000-000000000003",
            "2026-09-02T10:10:00",
            18,
            "New-ComplianceSearch",
            "SecurityComplianceCenter",
            // Single quotes, a bare value and PowerShell's `" escape.
            json!({"Parameters": "-Name 'Q4' -ExchangeLocation All -ContentMatchQuery \"invoice OR `\"remittance advice`\"\" -Force"}),
        ),
        rec(
            "c1000000-0000-4000-8000-000000000004",
            "2026-09-02T10:15:00",
            1,
            "Set-MailboxSearch",
            "Exchange",
            json!({"Parameters": [
                {"Name": "Identity", "Value": "Legal"},
                {"Name": "SearchQuery", "Value": "password reset"},
                {"Name": "SourceMailboxes", "Value": "ap@contoso.example"}
            ]}),
        ),
        // Not a search.
        rec(
            "c1000000-0000-4000-8000-000000000005",
            "2026-09-02T10:20:00",
            6,
            "FileDownloaded",
            "SharePoint",
            json!({"SourceFileName": "a.docx"}),
        ),
    ];
    let root = dir.join("exports");
    write(
        &root,
        "9b2e6f1a-3c4d-4e5f-8a9b-0c1d2e3f4a5b.csv",
        (ual::PURVIEW_HEADER.to_string() + &rows.concat()).as_bytes(),
    );
    let mut c = Case::create_or_open(&dir.join("case.duckdb")).unwrap();
    ingest_path(
        &mut c,
        &root,
        &ParserRegistry::builtin(),
        &IngestOptions::default(),
    )
    .unwrap();
    // An admin audit log record (no collector writes search cmdlets there yet): only its full command line.
    c.conn()
        .execute(
            "INSERT INTO admin_audit_events (record_key, collection_id, run_time, time_tz_assumed, caller, cmdlet,
                 object_modified, succeeded, client_ip, full_command)
             SELECT 'adm-1', min(collection_id), TIMESTAMPTZ '2026-09-02 10:25:00+00', false,
                    'mallory@contoso.example', 'New-MailboxSearch', 'Board', true, '203.0.113.66',
                    'New-MailboxSearch -Name ''Board'' -SearchQuery \"contract \"\"draft\"\"\" -SourceMailboxes ceo@contoso.example'
             FROM collections",
            [],
        )
        .unwrap();
    refresh(&mut c, &ProfileOptions::default()).unwrap();
    c
}

#[test]
fn searches_run_lists_each_kind_of_search_with_its_text_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    let c = searches_case(dir.path());
    c.lock_down().unwrap();
    let q = builtin::queries()
        .iter()
        .find(|q| q.id == "builtin:searches-run")
        .unwrap();
    let r = query::run_on(&c, q.sql, 100, 0).unwrap();
    let col = |name: &str| r.columns.iter().position(|c| c == name).unwrap();
    let got: Vec<(String, String, String, String)> = r
        .rows
        .iter()
        .map(|row| {
            let s = |i: usize| match &row[i] {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => String::new(),
                v => v.to_string(),
            };
            (
                s(col("operation")),
                s(col("query_text")),
                s(col("searched")),
                s(col("search_name")),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "SearchQueryInitiatedSharePoint".into(),
                "bank details".into(),
                String::new(),
                String::new()
            ),
            (
                "PurviewSearchUpdated".into(),
                "payroll OR \"wire instructions\"".into(),
                "[\"cfo@contoso.example\"]".into(),
                String::new()
            ),
            (
                "New-ComplianceSearch".into(),
                "invoice OR \"remittance advice\"".into(),
                "All".into(),
                "Q4".into()
            ),
            (
                "Set-MailboxSearch".into(),
                "password reset".into(),
                "ap@contoso.example".into(),
                "Legal".into()
            ),
            (
                "New-MailboxSearch".into(),
                "contract \"draft\"".into(),
                "ceo@contoso.example".into(),
                "Board".into()
            ),
        ],
        "{r:?}"
    );
    assert!(
        r.rows
            .iter()
            .all(|row| row[col("account")] == "mallory@contoso.example")
    );
}
