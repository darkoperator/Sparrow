# 1. Import the evidence

[Guide](README.md) · Next: [Investigate in the app](2-investigate.md)

![Animation: a collector folder becomes a new case](images/import.svg)

1. Open Sparrow and choose **New case from a folder…**, then **Choose a folder…**.
2. Pick the folder the collector wrote (`practice/Output` for the practice case). Nothing is written yet: Sparrow lists
   the files it found and whether it recognises each one.
3. Choose where to save the case, and check the options below.
4. Choose **Create the case and import**. When it finishes, read the result, then **Open the new case**.

The first time, the app asks for your name. It goes on every decision you make, so use the one you want in the report.

![The import dialog: 162 files recognised, the case file, date order, GeoIP folder and detection](images/import-preview.webp)

## The options

- **Dates written as day/month.** Leave it on "Work it out from the data" unless you know the collecting computer's
  setting. If the result warns about ambiguous dates, import again into a new case with the right order chosen.
- **GeoIP.** The folder with the MaxMind GeoLite2 City and ASN files (`practice/geoip` for the practice case). Without
  it there are no countries or network names, and the detection rules that need them don't run.
- **Skip detection.** Leave it off. Detection is what fills in Accounts and the findings.

## Read the result before you move on

![The import result: files imported and rows per source](images/import-result.webp)

Scroll down: **Errors and warnings** tells you what the case can't show. These are the ones to look for:

- **file is empty: the collector ran and wrote no records**. The question was asked and nothing came back. That is
  different from never having collected it.
- **duplicate file**. The same content was already loaded. Nothing is lost.
- **not recognised**, in the preview. Sparrow did not read that file, so look at it yourself.

## Add more evidence later

Choose **Import data…** in the header and pick the new folder. Events you already have are not duplicated, and flags you
set on a value, such as an IP address, cover the new events too.

## From the command line

```bash
sparrow discover practice/Output
sparrow ingest practice/Output --case contoso-bec.duckdb --geoip-dir practice/geoip
```

`discover` is the preview; `ingest` imports, profiles and runs detection. On the practice case `ingest` ends with exit
code 6: everything loaded, but the collector itself had lost part of some records, which the warnings list. Close the case in the app first: it can't be
imported into from the command line while the app has it open.

Next: [Investigate in the app](2-investigate.md)
