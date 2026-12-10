-- Searches run on mailboxes, SharePoint and OneDrive
-- The searches recorded in the case's audit data, earliest first, with their query text: Outlook mailbox searches
-- (logged only for mailboxes that audit SearchQueryInitiated), SharePoint and OneDrive searches, and content searches
-- that sweep many mailboxes and sites at once (Purview eDiscovery searches and their edits, compliance and mailbox
-- search cmdlets). An attacker searching for invoice, payment, wire, bank or password is looking for what to steal
-- or whom to defraud; a content search or export run by a new account or from a new IP is bulk theft. query_text is
-- empty when the record holds none; command keeps a cmdlet's full parameters. Search-Mailbox is not audited, so its
-- absence proves nothing.
WITH hits AS (
    SELECT * FROM events
    WHERE lower(operation) IN (
        -- Outlook, SharePoint and OneDrive searches
        'searchqueryinitiated', 'searchqueryinitiatedexchange', 'searchqueryinitiatedsharepoint',
        'sharepointsearchqueryinitiated', 'searchqueryperformed',
        -- Purview eDiscovery and classic content searches
        'purviewsearchadded', 'purviewsearchupdated', 'purviewsearchstatisticsjobsubmitted',
        'purviewsearchsamplejobsubmitted', 'purviewsearchexportjobsubmitted', 'purviewsearchaddtoreviewsetjobsubmitted',
        'searchcreated', 'searchupdated', 'searchstarted', 'searchpreviewed', 'searchexported',
        'searchexportdownloaded', 'searchresultspurged',
        -- The same from PowerShell
        'new-compliancesearch', 'set-compliancesearch', 'start-compliancesearch', 'new-compliancesearchaction',
        'new-mailboxsearch', 'set-mailboxsearch', 'start-mailboxsearch', 'search-mailbox'
    )
),
-- Only the matching records' details: never the whole audit log.
ual AS (
    SELECT CAST(u.record_id AS VARCHAR) AS record_key,
           any_value(s.query_text) AS search_text, any_value(s.scope) AS search_scope,
           any_value(u.mailbox_upn) AS mailbox, any_value(u.parameters) AS p, any_value(u.audit_data) AS a
    FROM ual_events u
    LEFT JOIN search_queries s ON s.record_id = u.record_id
    WHERE u.record_id IN (SELECT TRY_CAST(record_key AS UUID) FROM hits WHERE source_table = 'ual_events')
    GROUP BY 1
),
adm AS (
    SELECT record_key, any_value(parameters) AS p, any_value(full_command) AS command
    FROM admin_audit_events
    WHERE record_key IN (SELECT record_key FROM hits WHERE source_table = 'admin_audit_events')
    GROUP BY 1
),
detail AS (
    SELECT h.*, ual.search_text, ual.search_scope, ual.mailbox, ual.a,
           coalesce(ual.p, adm.p) AS p,
           -- Security & Compliance cmdlet records keep Parameters as one command-line string.
           coalesce(adm.command,
                    CASE WHEN json_type(ual.a->'Parameters') = 'VARCHAR' THEN (ual.a->>'Parameters') END) AS command
    FROM hits h
    LEFT JOIN ual ON h.source_table = 'ual_events' AND ual.record_key = h.record_key
    LEFT JOIN adm ON h.source_table = 'admin_audit_events' AND adm.record_key = h.record_key
),
-- The command line's -Name value pairs: "double" (`" and "" escapes), 'single' ('' escape) or a bare value.
args AS (
    SELECT *,
           list_transform(
               regexp_extract_all(command,
                   '(?:^|\s)-(\w+)\s+("(?:[^"`]|`.|"")*"|''(?:[^'']|'''')*''|[^\s"''-]\S*)', 1),
               lambda x: lower(x)) AS arg_names,
           list_transform(
               regexp_extract_all(command,
                   '(?:^|\s)-(\w+)\s+("(?:[^"`]|`.|"")*"|''(?:[^'']|'''')*''|[^\s"''-]\S*)', 2),
               lambda v: CASE WHEN v LIKE '"%' THEN replace(replace(v[2:-2], '`"', '"'), '""', '"')
                              WHEN v LIKE '''%' THEN replace(v[2:-2], '''''', '''')
                              ELSE v END) AS arg_values
    FROM detail
)
SELECT event_time, actor_upn AS account, workload, operation,
       coalesce(search_text, (a->>'QueryText'), (a->>'SearchQuery'), (a->>'Query'),
                p['ContentMatchQuery'], p['SearchQuery'],
                arg_values[list_position(arg_names, 'contentmatchquery')],
                arg_values[list_position(arg_names, 'searchquery')]) AS query_text,
       coalesce(mailbox,
                nullif(concat_ws('; ', p['ExchangeLocation'], p['SharePointLocation'], p['SourceMailboxes']), ''),
                nullif(concat_ws('; ', arg_values[list_position(arg_names, 'exchangelocation')],
                                 arg_values[list_position(arg_names, 'sharepointlocation')],
                                 arg_values[list_position(arg_names, 'sourcemailboxes')]), ''),
                CAST(a->'DataSources' AS VARCHAR),
                search_scope, (a->>'QuerySource')) AS searched,
       coalesce(p['Name'], p['Identity'], arg_values[list_position(arg_names, 'name')],
                arg_values[list_position(arg_names, 'identity')], (a->>'SearchName')) AS search_name,
       ip, ip_country AS country, asn_org, ip_kind, command
FROM args
ORDER BY event_time, account;
