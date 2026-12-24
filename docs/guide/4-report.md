# 4. Finish the case

[Guide](README.md) · Previous: [Work with an AI agent](3-work-with-an-agent.md)

## Verify the timeline

![The timeline: entries you added are verified, the agent's are still proposed](images/timeline-proposed.webp)

Entries you add yourself are verified from the start. Accepting an agent's entry in Review doesn't change its
status, so a **Proposed** one stays proposed: accepting says the decision was sound, verifying says it belongs in the story you tell the customer.

1. Read the entries in order. **Edit** any title the customer wouldn't understand.
2. Choose **Verify** for the ones that belong, and **Reject** for the rest.
3. Look for verified entries you didn't verify. An agent can mark its own entry verified, and it then shows as
   unreviewed until you accept it in Review.
4. Tick **Client view (verified only)** and read it once more as the customer will.

## Check before you export

- **Review** has no number beside it, and **Findings** lists nothing under Undecided that belongs in the report.
- In Events, **Unreviewed agent marks** shows nothing.
- Every attacker address on the case is flagged, including those that never signed in.
- **Access** has no "waiting for review" message and no what-if.

## Export

![The Export menu](images/export-menu.webp)

Choose **Export** in the header. **Reviewed only** applies to the **Report** and nothing else: leave it ticked for a
report that leaves your team.

- **Report**: Markdown, with the scope, the timeline and the accepted findings, each with its evidence. The executive
  summary is left for you to write.
- **Timeline CSV**: the verified timeline entries, not every event, for Timeline Explorer or a spreadsheet. It includes
  verified entries whose review is still pending, so empty the Review queue first.
- **Workbook**: the case as an Excel file, for working in. It includes decisions nobody has reviewed yet, labelled as
  such, so check it before you send it to anyone.
- **Access CSV** and **Access summary**: what the attacker reached, item by item or in short. This is usually what
  legal asks for.

The report includes the head hash of the case's decision history. Keep it somewhere outside the case: it is how you show
later that nothing was changed.

The report lists only findings with the status *confirmed*: the ones [you confirmed](2-investigate.md#decide-each-finding)
and the agent's that you accepted. The rest stay in the case.

## Hand over to another analyst

![Share: export your work, or import a colleague's](images/share.webp)

In **Share**, **Export my work…** writes your decisions to a file. A colleague who built a case from the same evidence can
import it, preview it, and accept or discard each item in Review. Send the file's SHA-256 separately so they can check it.

## Check your answers

If you followed the practice case, compare it with what really happened:

```bash
sparrow synth check --manifest practice/manifest.json --case contoso-bec.duckdb
```

That checks Sparrow's import and detection, not your decisions. For those, open `practice/manifest.json` and read
`storylines`: each has a time, an account (`actor`) and a `kind`. The `positive` ones were hostile and the `lookalike`
ones were innocent. An actor is whose story it is, not always a compromised account: some are only the target.
