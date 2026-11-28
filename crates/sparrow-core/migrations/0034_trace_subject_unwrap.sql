-- Migration 34: unwrap the portal message trace export's double-quoted subjects in place. Microsoft's portal CSV
-- writer quotes a subject holding a comma or a quote twice, so the stored text kept literal wrapping quotes. The
-- parsers now unwrap them (parsers/message_trace.rs, unwrap_portal_subject); this applies the same rule to cases
-- already ingested: a subject is unwrapped only when it has at least two characters, starts and ends with a quote,
-- and its inner text holds a comma or a doubled quote; the doubled quotes become single ones.
-- Only rows whose raw holds the portal key message_subject and whose stored subject equals that value are touched (Hawk
-- and Invictus raws use other keys; a Hawk-first row that merged a portal key keeps its own subject), and
-- their events summaries follow with the expressions of case/events/build.rs. ual_events is not scanned.
-- The events are fixed first: they join on the trace rows that still hold the old subject.

UPDATE events e SET summary = concat_ws(' ', t.status, CASE WHEN length(t.subject) >= 2 AND starts_with(t.subject, '"') AND ends_with(t.subject, '"')
                 AND (contains(substr(t.subject, 2, length(t.subject) - 2), ',') OR contains(substr(t.subject, 2, length(t.subject) - 2), '""'))
            THEN replace(substr(t.subject, 2, length(t.subject) - 2), '""', '"') ELSE t.subject END)
FROM message_trace t
WHERE e.source_table = 'message_trace' AND e.record_key = t.record_key
  AND json_extract(t.raw, '$.message_subject') IS NOT NULL AND t.subject IS NOT NULL
  AND t.subject = json_extract_string(t.raw, '$.message_subject')
  AND CASE WHEN length(t.subject) >= 2 AND starts_with(t.subject, '"') AND ends_with(t.subject, '"')
                 AND (contains(substr(t.subject, 2, length(t.subject) - 2), ',') OR contains(substr(t.subject, 2, length(t.subject) - 2), '""'))
            THEN replace(substr(t.subject, 2, length(t.subject) - 2), '""', '"') ELSE t.subject END IS DISTINCT FROM t.subject;

UPDATE events e SET summary = concat_ws(' ', t.event_id, t.source_context, CASE WHEN length(t.subject) >= 2 AND starts_with(t.subject, '"') AND ends_with(t.subject, '"')
                 AND (contains(substr(t.subject, 2, length(t.subject) - 2), ',') OR contains(substr(t.subject, 2, length(t.subject) - 2), '""'))
            THEN replace(substr(t.subject, 2, length(t.subject) - 2), '""', '"') ELSE t.subject END)
FROM message_trace_events t
WHERE e.source_table = 'message_trace_events' AND e.record_key = t.record_key
  AND json_extract(t.raw, '$.message_subject') IS NOT NULL AND t.subject IS NOT NULL
  AND t.subject = json_extract_string(t.raw, '$.message_subject')
  AND CASE WHEN length(t.subject) >= 2 AND starts_with(t.subject, '"') AND ends_with(t.subject, '"')
                 AND (contains(substr(t.subject, 2, length(t.subject) - 2), ',') OR contains(substr(t.subject, 2, length(t.subject) - 2), '""'))
            THEN replace(substr(t.subject, 2, length(t.subject) - 2), '""', '"') ELSE t.subject END IS DISTINCT FROM t.subject;

UPDATE message_trace SET subject = CASE WHEN length(subject) >= 2 AND starts_with(subject, '"') AND ends_with(subject, '"')
                 AND (contains(substr(subject, 2, length(subject) - 2), ',') OR contains(substr(subject, 2, length(subject) - 2), '""'))
            THEN replace(substr(subject, 2, length(subject) - 2), '""', '"') ELSE subject END
WHERE json_extract(raw, '$.message_subject') IS NOT NULL AND subject IS NOT NULL
  AND subject = json_extract_string(raw, '$.message_subject')
  AND CASE WHEN length(subject) >= 2 AND starts_with(subject, '"') AND ends_with(subject, '"')
                 AND (contains(substr(subject, 2, length(subject) - 2), ',') OR contains(substr(subject, 2, length(subject) - 2), '""'))
            THEN replace(substr(subject, 2, length(subject) - 2), '""', '"') ELSE subject END IS DISTINCT FROM subject;

UPDATE message_trace_events SET subject = CASE WHEN length(subject) >= 2 AND starts_with(subject, '"') AND ends_with(subject, '"')
                 AND (contains(substr(subject, 2, length(subject) - 2), ',') OR contains(substr(subject, 2, length(subject) - 2), '""'))
            THEN replace(substr(subject, 2, length(subject) - 2), '""', '"') ELSE subject END
WHERE json_extract(raw, '$.message_subject') IS NOT NULL AND subject IS NOT NULL
  AND subject = json_extract_string(raw, '$.message_subject')
  AND CASE WHEN length(subject) >= 2 AND starts_with(subject, '"') AND ends_with(subject, '"')
                 AND (contains(substr(subject, 2, length(subject) - 2), ',') OR contains(substr(subject, 2, length(subject) - 2), '""'))
            THEN replace(substr(subject, 2, length(subject) - 2), '""', '"') ELSE subject END IS DISTINCT FROM subject;
