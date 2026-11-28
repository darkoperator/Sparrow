//! Column specs of the state tables (migration 0004), the Phase 2c event tables (migration
//! 0005) and the Phase 3 tables (migration 0006), used by the staged loader (`ingest::state`).
//! `columns` lists everything between `collected_at` and `raw`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadMode {
    /// Latest wins (spec 5.2), per column: a copy writes each column it provides unless a
    /// newer collection already wrote that column (`column_collections`), so the final
    /// values do not depend on the ingest order.
    LatestWins,
    /// The first copy wins; later copies only add sightings.
    InsertOnly,
    /// Evidence tables: the first copy of a record wins; a later copy adds a sighting and fills
    /// only the columns the stored row still has as NULL (never overwrites).
    FillMissing,
}

#[derive(Debug, Clone, Copy)]
pub struct Col {
    pub name: &'static str,
    /// DuckDB type used to cast the staged text (`VARCHAR[]`, `STRUCT(...)`, enum names, ...).
    pub sql_type: &'static str,
    /// Keep the stored value when the incoming one is NULL (identity-like columns that
    /// some sources of the same entity lack).
    pub keep_when_null: bool,
}

pub const fn col(name: &'static str, sql_type: &'static str) -> Col {
    Col {
        name,
        sql_type,
        keep_when_null: false,
    }
}

pub const fn keep(name: &'static str, sql_type: &'static str) -> Col {
    Col {
        name,
        sql_type,
        keep_when_null: true,
    }
}

#[derive(Debug)]
pub struct TableSpec {
    pub table: &'static str,
    pub mode: LoadMode,
    pub columns: &'static [Col],
}

impl TableSpec {
    pub fn col(&self, name: &str) -> Option<&Col> {
        self.columns.iter().find(|c| c.name == name)
    }
}

const V: &str = "VARCHAR";
const B: &str = "BOOLEAN";
const T: &str = "TIMESTAMPTZ";
const L: &str = "VARCHAR[]";
const J: &str = "JSON";
const I: &str = "INTEGER";
const BI: &str = "BIGINT";
const D: &str = "DOUBLE";
const M: &str = "MAP(VARCHAR, VARCHAR)";

pub static USERS: TableSpec = TableSpec {
    table: "users",
    mode: LoadMode::LatestWins,
    columns: &[
        col("user_id", V),
        col("upn", V),
        col("display_name", V),
        col("mail", V),
        col("account_enabled", B),
        col("created", T),
        col("deleted", T),
        col("last_password_change", T),
        col("user_type", V),
        col("on_prem_sync", B),
        col("state_changed", T),
        col("last_signin", T),
        col("department", V),
        col("job_title", V),
    ],
};

pub static ROLE_ASSIGNMENTS: TableSpec = TableSpec {
    table: "role_assignments",
    mode: LoadMode::LatestWins,
    columns: &[
        col("source", "role_source"),
        col("role_name", V),
        col("principal_upn", V),
        col("principal_id", V),
        col("principal_name", V),
        col("principal_type", V),
        col("assignment_type", V),
        col("assignment_name", V),
        col("enabled", B),
        col("start_time", T),
        col("end_time", T),
    ],
};

pub static OAUTH_GRANTS: TableSpec = TableSpec {
    table: "oauth_grants",
    mode: LoadMode::LatestWins,
    columns: &[
        col("permission_type", "permission_type"),
        col("client_id", V),
        col("client_name", V),
        col("resource_id", V),
        col("resource_name", V),
        col("permission", V),
        col("consent_type", V),
        col("principal_id", V),
        col("principal_name", V),
        col("principal_upn", V),
        col("risk_category", V),
        col("publisher", V),
        col("verified_publisher", V),
        col("created", T),
        col("sign_in_audience", V),
    ],
};

pub static APP_CREDENTIALS: TableSpec = TableSpec {
    table: "app_credentials",
    mode: LoadMode::LatestWins,
    columns: &[
        col("app_object_id", V),
        col("app_name", V),
        col("key_id", V),
        col("cred_type", "credential_type"),
        col("key_type", V),
        col("start_time", T),
        col("end_time", T),
        col("owner", "credential_owner"),
    ],
};

pub static INBOX_RULES: TableSpec = TableSpec {
    table: "inbox_rules",
    mode: LoadMode::LatestWins,
    columns: &[
        col("kind", "rule_kind"),
        col("mailbox", V),
        keep("mailbox_upn", V),
        col("rule_identity", V),
        col("name", V),
        col("enabled", B),
        col("in_error", B),
        col("priority", I),
        col("forward_to", L),
        col("forward_as_attachment_to", L),
        col("redirect_to", L),
        col("delete_message", B),
        col("soft_delete", B),
        col("move_to_folder", V),
        col("copy_to_folder", V),
        col("mark_as_read", B),
        col("stop_processing", B),
        col("from_addresses", L),
        col("subject_contains", L),
        col("body_contains", L),
        col("subject_or_body_contains", L),
        col("has_attachment", B),
        col("source_folder", V),
        col("description", V),
        col("source", V),
    ],
};

pub static MAILBOXES: TableSpec = TableSpec {
    table: "mailboxes",
    mode: LoadMode::LatestWins,
    columns: &[
        col("upn", V),
        keep("display_name", V),
        keep("primary_smtp_address", V),
        keep("object_id", V),
        keep("mailbox_guid", V),
        keep("recipient_type", V),
        col("forwarding_smtp_address", V),
        col("forwarding_address", V),
        col("deliver_and_forward", B),
        col("audit_enabled", B),
        col("audit_owner", L),
        col("audit_delegate", L),
        col("audit_admin", L),
        col("pop_enabled", B),
        col("imap_enabled", B),
        col("ews_enabled", B),
        col("owa_enabled", B),
        col("activesync_enabled", B),
        col("mapi_enabled", B),
        col("auto_reply_state", V),
        col("auto_reply_start", T),
        col("auto_reply_end", T),
        col("auto_reply_external_audience", V),
        col("auto_reply_message", V),
        col("auto_reply_external_message", V),
        col("when_changed", T),
        col("audit_bypass_enabled", B),
        col("default_audit_set", L),
        col("effective_audit_state", V),
    ],
};

pub static AUDIT_CONFIG: TableSpec = TableSpec {
    table: "audit_config",
    mode: LoadMode::LatestWins,
    columns: &[
        col("admin_audit_log_enabled", B),
        col("unified_audit_log_ingestion_enabled", B),
        col("admin_audit_log_age_limit", V),
        col("log_level", V),
        col("audit_disabled", B),
        col("security_defaults_enabled", B),
    ],
};

pub static TENANT_SETTINGS: TableSpec = TableSpec {
    table: "tenant_settings",
    mode: LoadMode::LatestWins,
    columns: &[col("source", V), col("name", V), col("value", J)],
};

pub static TRANSPORT_RULES: TableSpec = TableSpec {
    table: "transport_rules",
    mode: LoadMode::LatestWins,
    columns: &[
        col("name", V),
        col("guid", V),
        col("state", V),
        col("mode", V),
        col("priority", I),
        col("created_by", V),
        col("last_modified_by", V),
        col("when_changed", T),
        col("description", V),
        col("conditions", J),
        col("exceptions", J),
        col("actions", J),
        col("redirect_to", L),
        col("blind_copy_to", L),
        col("copy_to", L),
        col("add_to_recipients", L),
    ],
};

pub static REMOTE_DOMAINS: TableSpec = TableSpec {
    table: "remote_domains",
    mode: LoadMode::LatestWins,
    columns: &[
        col("domain_name", V),
        col("name", V),
        col("auto_forward_enabled", B),
        col("allowed_ooo_type", V),
        col("when_changed", T),
    ],
};

pub static MOBILE_DEVICES: TableSpec = TableSpec {
    table: "mobile_devices",
    mode: LoadMode::LatestWins,
    columns: &[
        col("mailbox", V),
        col("device_id", V),
        col("friendly_name", V),
        col("device_type", V),
        col("model", V),
        col("os", V),
        col("user_agent", V),
        col("client_type", V),
        col("first_sync", T),
        col("last_sync", T),
        col("access_state", V),
        col("access_state_reason", V),
        col("is_managed", B),
        col("is_compliant", B),
        col("is_disabled", B),
        col("when_created", T),
    ],
};

pub static RISKY_USERS: TableSpec = TableSpec {
    table: "risky_users",
    mode: LoadMode::LatestWins,
    columns: &[
        col("user_id", V),
        col("upn", V),
        col("display_name", V),
        col("risk_level", V),
        col("risk_state", V),
        col("risk_detail", V),
        col("risk_last_updated", T),
        col("is_deleted", B),
        col("is_processing", B),
    ],
};

pub const LOCATION_TYPE: &str =
    "STRUCT(city VARCHAR, state VARCHAR, country VARCHAR, latitude DOUBLE, longitude DOUBLE)";

pub static RISK_DETECTIONS: TableSpec = TableSpec {
    table: "risk_detections",
    mode: LoadMode::LatestWins,
    columns: &[
        col("detection_id", V),
        col("detected_time", T),
        col("activity_time", T),
        col("last_updated_time", T),
        col("activity", V),
        col("risk_event_type", V),
        col("risk_level", V),
        col("risk_state", V),
        col("risk_detail", V),
        col("detection_timing", V),
        col("source", V),
        col("token_issuer_type", V),
        col("ip", V),
        col("user_upn", V),
        col("user_id", V),
        col("user_display_name", V),
        col("correlation_id", V),
        col("request_id", V),
        col("location", LOCATION_TYPE),
        col("additional_info", J),
    ],
};

pub static SECURITY_ALERTS: TableSpec = TableSpec {
    table: "security_alerts",
    mode: LoadMode::FillMissing,
    columns: &[
        col("alert_id", V),
        col("created_time", T),
        col("event_time", T),
        col("last_modified", T),
        col("closed_time", T),
        col("title", V),
        col("category", V),
        col("severity", V),
        col("status", V),
        col("description", V),
        col("detection_source", V),
        col("affected_users", L),
        col("affected_ips", L),
        col("affected_hosts", L),
        col("azure_tenant_id", V),
        col("confidence", I),
        col("provider", V),
        col("vendor", V),
        col("incident_ids", L),
        col("comments", V),
        col("tags", L),
    ],
};

pub static SECURE_SCORE: TableSpec = TableSpec {
    table: "secure_score",
    mode: LoadMode::LatestWins,
    columns: &[
        col("title", V),
        col("category", V),
        col("service", V),
        col("status", V),
        col("current_score", D),
        col("max_score", D),
        col("state", V),
        col("action_type", V),
        col("action_url", V),
        col("implementation_cost", V),
        col("user_impact", V),
        col("tier", V),
        col("rank", I),
        col("deprecated", B),
        col("threats", L),
        col("last_modified", T),
    ],
};

pub static AZURE_ACTIVITY: TableSpec = TableSpec {
    table: "azure_activity",
    mode: LoadMode::FillMissing,
    columns: &[
        col("event_data_id", V),
        col("event_time", T),
        col("time_tz_assumed", B),
        col("caller", V),
        col("operation_name", V),
        col("category", V),
        col("level", V),
        col("status", V),
        col("sub_status", V),
        col("resource_id", V),
        col("resource_group", V),
        col("resource_provider", V),
        col("subscription_id", V),
        col("tenant_id", V),
        col("ip", V),
        col("correlation_id", V),
        col("claims", J),
        col("properties", J),
    ],
};

pub static EMAIL_ARTIFACTS: TableSpec = TableSpec {
    table: "email_artifacts",
    mode: LoadMode::LatestWins,
    columns: &[
        col("source", V),
        col("message_id", V),
        col("subject", V),
        col("from_address", V),
        col("from_display", V),
        col("return_path", V),
        col("to_addresses", L),
        col("cc_addresses", L),
        col("sent", T),
        col("received_hops", J),
        col("auth_results", V),
        col("spf", V),
        col("dkim", V),
        col("dmarc", V),
        col("auth_as", V),
        col("auth_mechanism", V),
        col("originating_ip", V),
        col("p1_p2_match", B),
        col("attachment_names", L),
        col("headers", J),
        col("findings", J),
    ],
};

pub static COLLECTOR_FLAGS: TableSpec = TableSpec {
    table: "collector_flags",
    mode: LoadMode::InsertOnly,
    columns: &[
        col("file_id", "BIGINT"),
        col("flag_type", V),
        col("category", V),
        col("flag_time", T),
        col("subject", V),
        col("description", V),
        col("linked_table", V),
        col("linked_key", V),
    ],
};

pub const DEVICE_TYPE: &str = "STRUCT(device_id VARCHAR, display_name VARCHAR, os VARCHAR, browser VARCHAR, is_compliant BOOLEAN, is_managed BOOLEAN, trust_type VARCHAR)";

pub static SIGNINS: TableSpec = TableSpec {
    table: "signins",
    mode: LoadMode::FillMissing,
    columns: &[
        col("signin_id", V),
        col("event_time", T),
        col("time_tz_assumed", B),
        col("event_type", "signin_event_type"),
        col("user_upn", V),
        col("user_id", V),
        col("user_display_name", V),
        col("app_id", V),
        col("app_name", V),
        col("resource_id", V),
        col("resource_name", V),
        col("ip", V),
        col("user_agent", V),
        col("client_app", V),
        col("is_interactive", B),
        col("status", V),
        col("error_code", I),
        col("failure_reason", V),
        col("ca_status", V),
        col("ca_policies", J),
        col("risk_level_during", V),
        col("risk_level_aggregated", V),
        col("risk_state", V),
        col("risk_detail", V),
        col("risk_event_types", L),
        col("auth_requirement", V),
        col("mfa_result", V),
        col("mfa_detail", V),
        col("auth_methods", L),
        col("device", DEVICE_TYPE),
        col("location", LOCATION_TYPE),
        col("asn", I),
        col("session_id", V),
        col("correlation_id", V),
        col("unique_token_id", V),
        col("token_issuer_type", V),
        col("incoming_token_type", V),
        col("cross_tenant_access_type", V),
        col("home_tenant_id", V),
        col("resource_tenant_id", V),
    ],
};

pub static DIRECTORY_AUDITS: TableSpec = TableSpec {
    table: "directory_audits",
    mode: LoadMode::FillMissing,
    columns: &[
        col("audit_id", V),
        col("event_time", T),
        col("time_tz_assumed", B),
        col("activity", V),
        col("category", V),
        col("operation_type", V),
        col("result", V),
        col("result_reason", V),
        col("logged_by_service", V),
        col("initiated_by_upn", V),
        col("initiated_by_user_id", V),
        col("initiated_by_app_id", V),
        col("initiated_by_app_name", V),
        col("initiated_by_ip", V),
        col("targets", J),
        col("modified_properties", J),
        col("additional_details", J),
        col("correlation_id", V),
        col("data_completeness", "data_completeness"),
    ],
};

pub static MESSAGE_TRACE: TableSpec = TableSpec {
    table: "message_trace",
    mode: LoadMode::FillMissing,
    columns: &[
        col("message_trace_id", V),
        col("received", T),
        col("time_tz_assumed", B),
        col("sender", V),
        col("recipient", V),
        col("subject", V),
        col("status", V),
        col("from_ip", V),
        col("to_ip", V),
        col("size_bytes", BI),
        col("internet_message_id", V),
        col("organization", V),
        col("direction", V),
        col("connector_id", V),
    ],
};

pub static MESSAGE_TRACE_EVENTS: TableSpec = TableSpec {
    table: "message_trace_events",
    mode: LoadMode::FillMissing,
    columns: &[
        col("event_time", T),
        col("time_tz_assumed", B),
        col("network_message_id", V),
        col("internal_message_id", V),
        col("internet_message_id", V),
        col("event_id", V),
        col("source", V),
        col("source_context", V),
        col("sender", V),
        col("recipients", J),
        col("related_recipient", V),
        col("recipient_status", V),
        col("client_ip", V),
        col("client_hostname", V),
        col("server_ip", V),
        col("server_hostname", V),
        col("original_client_ip", V),
        col("original_server_ip", V),
        col("connector_id", V),
        col("total_bytes", BI),
        col("recipient_count", I),
        col("reference", V),
        col("subject", V),
        col("return_path", V),
        col("message_info", V),
        col("directionality", V),
        col("tenant_id", V),
        col("custom_data", V),
    ],
};

pub static MAILBOX_AUDIT_LEGACY: TableSpec = TableSpec {
    table: "mailbox_audit_legacy",
    mode: LoadMode::FillMissing,
    columns: &[
        col("event_time", T),
        col("time_tz_assumed", B),
        col("mailbox_upn", V),
        col("mailbox_guid", V),
        col("operation", V),
        col("operation_result", V),
        col("logon_type", V),
        col("logon_user", V),
        col("logon_user_sid", V),
        col("client_ip", V),
        col("client_info", V),
        col("client_machine", V),
        col("client_process", V),
        col("external_access", B),
        col("folder_path", V),
        col("dest_folder_path", V),
        col("dest_mailbox_upn", V),
        col("cross_mailbox", B),
        col("subjects", L),
        col("internet_message_ids", L),
        col("items_paired", B),
        col("session_id", V),
        col("app_id", V),
        col("client_app_id", V),
    ],
};

pub static ADMIN_AUDIT_EVENTS: TableSpec = TableSpec {
    table: "admin_audit_events",
    mode: LoadMode::FillMissing,
    columns: &[
        col("run_time", T),
        col("time_tz_assumed", B),
        col("caller", V),
        col("cmdlet", V),
        col("object_modified", V),
        col("parameters", M),
        col("modified_properties", J),
        col("succeeded", B),
        col("error", V),
        col("external_access", B),
        col("client_ip", V),
        col("session_id", V),
        col("app_id", V),
        col("client_app_id", V),
        col("originating_server", V),
        col("full_command", V),
        col("data_completeness", "data_completeness"),
    ],
};

pub static MAILBOX_PERMISSIONS: TableSpec = TableSpec {
    table: "mailbox_permissions",
    mode: LoadMode::LatestWins,
    columns: &[
        col("mailbox_upn", V),
        keep("mailbox_display_name", V),
        keep("recipient_type", V),
        col("grantee", V),
        keep("grantee_upn", V),
        col("permission", "mailbox_right"),
        col("folder", V),
        col("access_rights", L),
        col("deny", B),
        col("inheritance", V),
    ],
};

pub static LICENSES: TableSpec = TableSpec {
    table: "licenses",
    mode: LoadMode::LatestWins,
    columns: &[
        col("source", V),
        col("sku_part_number", V),
        col("sku_id", V),
        col("license_tier", V),
        col("capability_status", V),
        col("consumed_units", I),
        col("enabled_units", I),
        col("service_plans", L),
        col("confidence", "license_confidence"),
    ],
};

pub static USER_LICENSES: TableSpec = TableSpec {
    table: "user_licenses",
    mode: LoadMode::LatestWins,
    columns: &[
        col("source", V),
        col("upn", V),
        col("user_id", V),
        col("sku_part_number", V),
        col("sku_id", V),
        col("service_plans", L),
    ],
};

pub static MFA_REGISTRATION: TableSpec = TableSpec {
    table: "mfa_registration",
    mode: LoadMode::LatestWins,
    columns: &[
        col("upn", V),
        col("user_id", V),
        col("display_name", V),
        col("user_type", V),
        col("is_admin", B),
        col("mfa_status", V),
        col("is_mfa_registered", B),
        col("is_mfa_capable", B),
        col("is_sspr_registered", B),
        col("is_sspr_enabled", B),
        col("is_sspr_capable", B),
        col("is_passwordless_capable", B),
        col("methods", L),
        col("default_method", V),
        col("system_preferred_methods", L),
        col("method_email", B),
        col("method_fido2", B),
        col("method_authenticator_app", B),
        col("method_password", B),
        col("method_phone", B),
        col("method_software_oath", B),
        col("method_hello_business", B),
        col("method_temporary_access_pass", B),
        col("method_qr_code_pin", B),
        col("last_updated", T),
    ],
};

pub static CA_POLICIES: TableSpec = TableSpec {
    table: "ca_policies",
    mode: LoadMode::LatestWins,
    columns: &[
        col("policy_id", V),
        col("display_name", V),
        col("state", V),
        col("created", T),
        col("modified", T),
        col("description", V),
        col("include_users", L),
        col("exclude_users", L),
        col("include_groups", L),
        col("exclude_groups", L),
        col("include_roles", L),
        col("exclude_roles", L),
        col("include_applications", L),
        col("exclude_applications", L),
        col("client_app_types", L),
        col("include_platforms", L),
        col("exclude_platforms", L),
        col("include_locations", L),
        col("exclude_locations", L),
        col("user_risk_levels", L),
        col("sign_in_risk_levels", L),
        col("service_principal_risk_levels", L),
        col("user_actions", L),
        col("built_in_controls", L),
        col("grant_operator", V),
        col("device_filter_mode", V),
        col("device_filter_rule", V),
        col("session_controls", J),
    ],
};

pub static APPLICATIONS: TableSpec = TableSpec {
    table: "applications",
    mode: LoadMode::LatestWins,
    columns: &[
        col("app_id", V),
        col("object_id", V),
        col("display_name", V),
        col("description", V),
        col("owner_org_id", V),
        col("created", T),
        col("enabled", B),
        col("publisher", V),
        col("verified_publisher", V),
        col("sign_in_audience", V),
        col("application_type", V),
        col("reply_urls", L),
        col("has_secrets", B),
        col("has_certs", B),
        col("required_api_permission_count", I),
        col("association_type", V),
        col("associated_user", V),
    ],
};

pub static DEVICES: TableSpec = TableSpec {
    table: "devices",
    mode: LoadMode::LatestWins,
    columns: &[
        col("device_id", V),
        col("object_id", V),
        col("display_name", V),
        col("os", V),
        col("os_version", V),
        col("trust_type", V),
        col("is_compliant", B),
        col("is_managed", B),
        col("is_rooted", B),
        col("enabled", B),
        col("ownership", V),
        col("enrollment_type", V),
        col("management_type", V),
        col("manufacturer", V),
        col("model", V),
        col("profile_type", V),
        col("on_prem_sync", B),
        col("created", T),
        col("last_signin", T),
        col("owners", L),
        col("users", L),
    ],
};

pub static GROUPS: TableSpec = TableSpec {
    table: "groups",
    mode: LoadMode::LatestWins,
    columns: &[
        col("group_id", V),
        col("display_name", V),
        col("description", V),
        col("mail", V),
        col("mail_enabled", B),
        col("mail_nickname", V),
        col("security_enabled", B),
        col("group_types", L),
        col("is_dynamic", B),
        col("membership_rule", V),
        col("membership_rule_state", V),
        col("created", T),
        col("renewed", T),
        col("expiration", T),
        col("visibility", V),
        col("on_prem_sync", B),
        col("is_assignable_to_role", B),
        col("classification", V),
        col("proxy_addresses", L),
    ],
};

pub static GROUP_MEMBERS: TableSpec = TableSpec {
    table: "group_members",
    mode: LoadMode::LatestWins,
    columns: &[
        col("group_id", V),
        col("group_name", V),
        col("member_id", V),
        col("member_display_name", V),
        col("member_mail", V),
        col("member_upn", V),
    ],
};

pub static ALL: &[&TableSpec] = &[
    &USERS,
    &ROLE_ASSIGNMENTS,
    &OAUTH_GRANTS,
    &APP_CREDENTIALS,
    &INBOX_RULES,
    &MAILBOXES,
    &AUDIT_CONFIG,
    &TENANT_SETTINGS,
    &TRANSPORT_RULES,
    &REMOTE_DOMAINS,
    &MOBILE_DEVICES,
    &RISKY_USERS,
    &RISK_DETECTIONS,
    &SECURITY_ALERTS,
    &SECURE_SCORE,
    &AZURE_ACTIVITY,
    &EMAIL_ARTIFACTS,
    &COLLECTOR_FLAGS,
    &SIGNINS,
    &DIRECTORY_AUDITS,
    &MESSAGE_TRACE,
    &MESSAGE_TRACE_EVENTS,
    &MAILBOX_AUDIT_LEGACY,
    &ADMIN_AUDIT_EVENTS,
    &MAILBOX_PERMISSIONS,
    &LICENSES,
    &USER_LICENSES,
    &MFA_REGISTRATION,
    &CA_POLICIES,
    &APPLICATIONS,
    &DEVICES,
    &GROUPS,
    &GROUP_MEMBERS,
];
