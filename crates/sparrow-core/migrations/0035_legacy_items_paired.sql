-- Migration 35: mailbox_audit_legacy.items_paired. The parser now keeps internet_message_ids and subjects index-aligned
-- (a missing id or subject is a NULL element), so the access report can trust subjects[i] for internet_message_ids[i]
-- on a multi-message record. Rows written by older builds stay NULL: their lists may be misaligned.
ALTER TABLE mailbox_audit_legacy ADD COLUMN items_paired BOOLEAN;
COMMENT ON COLUMN mailbox_audit_legacy.items_paired IS 'TRUE when subjects[i] and internet_message_ids[i] describe the same message (both lists were built from ItemInternetMessageId/ItemSubject and SourceItems entries as (id, subject) pairs, a missing field being a NULL element); FALSE when they came from the unpaired SourceItem*List texts; NULL on rows ingested before this column existed.';
COMMENT ON COLUMN mailbox_audit_legacy.subjects IS 'ItemSubject and SourceItems[].Subject, paired by index with internet_message_ids when items_paired (NULL elements for a missing field); else SourceItemSubjectsList.';
COMMENT ON COLUMN mailbox_audit_legacy.internet_message_ids IS 'ItemInternetMessageId and SourceItems[].InternetMessageId, paired by index with subjects when items_paired (NULL elements for a missing field); else SourceItemInternetMessageIdsList.';
