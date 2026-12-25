# 3. Work with an AI agent

[Guide](README.md) · Previous: [Investigate in the app](2-investigate.md) · Next: [Finish the case](4-report.md)

An agent works the same case you have open, through the `sparrow` command. It can read everything and propose
decisions. You accept or discard them.

![Animation: the agent records decisions in a terminal, and the analyst reviews them in the app](images/agent-handoff.svg)

## Before you start: where the evidence goes

The agent sends what it reads to whoever runs its AI model. With real evidence that means customer data, so check that
your agreement with the customer and your provider's terms allow it. Sparrow itself sends nothing.

## Set up

1. Install Sparrow with the installer, or run `sparrow skills install`. That teaches Claude Code, Codex, OpenCode and Pi
   how to triage with Sparrow.
2. Open the case in the app, with your name set.
3. Start your agent in a terminal on the same computer.

The app and the command must come from the same release, or they refuse to talk to each other. An agent in a sandbox also
needs [two permissions](../REFERENCE.md#agent-bridge).

## What to ask

Give it the case, what you know, and what you want back:

> Use the sparrow-triage skill on `contoso-bec.duckdb`. Bryce Jacoby's account is compromised from 21 August and I have
> flagged 203.0.113.1, .2 and .4. Check the other accounts with findings. For each, tell me whether it is compromised, with
> the evidence. Record your decisions as agent `claude`, and propose timeline entries for the key events.

These habits get better answers:

- **Say what you already know**, so it doesn't repeat your work.
- **Ask about one thing at a time**: an account, a date, an address.
- **Ask what would prove it wrong**, and which evidence is missing.
- **Ask for the record behind each claim.** `sparrow verify` checks one against the original file.

## What it found here

The agent looked at Frances Sawyer on 7 September:

```bash
sparrow investigate --user frances.sawyer@contoso.example --on 2026-09-07 --pad 12h --case contoso-bec.duckdb
```

One of Frances's sessions started at their usual address. Twenty minutes later it carried on from a network they had
never used, in the same country and with the same phone app. Fifteen minutes after that came an inbox rule named `..`, hiding
the same invoice and payment words as Bryce's. The matching country is why this is easy to miss by eye.

## Review what it did

While the agent works, its name appears in the header and the count on **Review** goes up.

![Review: the agent's reason, the change it made, and the facts and evidence behind it](images/review.webp)

For a finding, read the **Reason**, then check it against the **Facts** and **Evidence** below. **Guidance** says what a
false alarm looks like for that rule. For a timeline entry, open its **Evidence**. Then choose **Accept** or **Discard** (keys: `j`/`k` to move, `a`, `d`).

Discarding is normal. Here the agent called Harper's mail forwarding harmless because it goes to a colleague. That is
probably right, but only Harper can say whether they set it up. Say why in the comment; it goes in the case history.

![Discarding an agent's decision, with a comment](images/review-discard.webp)

### Three places need your decision

Review is not the only one:

| What the agent did | Where you decide |
| --- | --- |
| Finding status, indicator, timeline entry | **Review**, **To review**: Accept or Discard |
| Flag or tag on events | **Events**: set the "All events" list to **Unreviewed agent marks**, tick the rows, **Confirm AI marks** |
| Timeline entry, after you accept it | **Timeline**: **Verify** ([next chapter](4-report.md)) |

The second one matters most. When an agent flags an address, accepting its *indicator* in Review does not confirm its
*flag*. Until you confirm the flag in Events, Access leaves out what that address reached, and says so.

![Confirming an agent's flag, with a warning that it covers every event from that address](images/confirm-ai-marks.webp)

## What an agent can and can't do

- Every decision it records is stored under its name, as working for you, in a history that shows tampering. You are
  recorded as the reviewer when you accept or discard it.
- It can't accept its own work: there is no command for that.
- It can't change evidence, or import and re-run detection while you have the case open.
- Its decisions show in the case at once, marked as unreviewed. With **Reviewed only** ticked, the report leaves them out
  until you accept them. It also leaves out all of the agent's notes, because notes can't be accepted: write your own
  note for anything worth keeping.

Next: [Finish the case](4-report.md)
