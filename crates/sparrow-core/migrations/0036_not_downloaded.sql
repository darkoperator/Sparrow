-- Migration 36: not_downloaded. The files and folders of a collection that a SharePoint/OneDrive download error report
-- (___All_Errors.txt and its __<folder> mirror of _Error.txt stubs) lists as not downloaded: evidence the collector wrote
-- that the case lacks. Each ingest of a collection replaces its rows.
CREATE TABLE not_downloaded (
    collection_id BIGINT NOT NULL, rel_path VARCHAR NOT NULL, reported_in VARCHAR NOT NULL
);
COMMENT ON TABLE not_downloaded IS 'Files and folders of a collection that a SharePoint/OneDrive download error report lists as not downloaded (the browser download of a folder left them behind). The collector wrote them, so their evidence exists at the source: download them again. Availability reports the evidence they hold as partial. Each ingest of the collection replaces its rows with what the report now lists.';
COMMENT ON COLUMN not_downloaded.collection_id IS 'collections.collection_id of the collection the path belongs to.';
COMMENT ON COLUMN not_downloaded.rel_path IS 'Path relative to the collection root, components joined with /, as source_files.rel_path; empty when the root itself is listed. A listed folder may still hold files that did download.';
COMMENT ON COLUMN not_downloaded.reported_in IS 'Absolute path of the ___All_Errors.txt report, or of the _Error.txt stub, that lists it.';
