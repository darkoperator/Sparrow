# Investigating with Sparrow

This guide follows one business email compromise from the collector's files to the finished report. You can work it
alone in the review app, or with an AI agent doing part of the digging while you decide what stands.

1. [Import the evidence](1-import.md)
2. [Investigate in the app](2-investigate.md): find the account, narrow the events, flag, tag, note, pivot, decide
3. [Work with an AI agent](3-work-with-an-agent.md): what to ask, and how to review what it did
4. [Finish the case](4-report.md): verify the timeline, export, share

```mermaid
flowchart LR
    A[Collector folder] --> B[Import]
    B --> C[Accounts:<br/>where to start]
    C --> D[Events:<br/>search, flag, tag, note]
    D --> E[Access:<br/>what was reached]
    C --> G[AI agent<br/>works the same case]
    G --> R[You review:<br/>accept or discard]
    R --> E
    E --> T[Verified timeline]
    T --> X[Report and exports]
```

The pictures show a synthetic case. Every name, address and message in them is made up. The animations loop; the steps
beside them say the same thing, and with "reduce motion" on in your system they show only the last step.

For every option and field, see the [reference](../REFERENCE.md). For what to collect in the first place, see
[what to collect, by licence](../COLLECTION.md).

## Follow along with the same case

[Install Sparrow](../../README.md#install-a-release), then make the practice evidence in a terminal:

```bash
sparrow synth --scenario bec-aitm --collector invictus --out practice
```

It writes three things:

- `practice/Output`: the evidence, laid out as Microsoft-Extractor-Suite writes it. This is the folder to import.
- `practice/geoip`: small made-up GeoIP databases that match the evidence.
- `practice/manifest.json`: the answers. Leave it until you are done.

## What happened at Contoso

The customer reports that a partner company received changed bank details from Bryce Jacoby on 21 August. That is all
you know. By the end of the guide you will have found the sign-in that started it, what the attacker set up and read,
and other accounts nobody had mentioned.
