# 2. Investigate in the app

[Guide](README.md) · Previous: [Import](1-import.md) · Next: [Work with an AI agent](3-work-with-an-agent.md)

## Start with Accounts

![Accounts: Bryce Jacoby first, with 26 findings across six stages](images/accounts.webp)

**Accounts** lists every account with findings, worst first. Bryce Jacoby has 26, across every stage from a suspicious
sign-in to sending mail, and the first suspicious moment is 21 August at 09:12 UTC. That matches the customer's date.

- The small icon beside a name opens that **account's tab**. Clicking the name itself opens **Review** for that
  account: its findings, ready for [your decision](#decide-each-finding), or first the agent decisions waiting for you.
- The addresses on the right are leads, with the reason in brackets. `acts_without_signin` is worth remembering: the
  account did things from that address but never signed in from it.
- A finding is a lead, not a verdict. Six accounts here are marked high, and not all of them are compromised.

## Narrow the events and flag the attacker

![Animation: narrow 11,409 events to 123, then flag the attacker's address](images/search-and-flag.svg)

1. In **Events**, type `bryce.jacoby` in the search box.
2. Set **From** to `2026-08-21T09:00:00Z` and **To** to `2026-08-21T12:30:00Z`, then **Search**. Times are UTC.
3. Click **Time** to sort oldest first, and read down. The attack is there in order: the sign-in, a new MFA method, two
   inbox rules, consent to an app, forwarding.
4. Right-click the address `203.0.113.2` and choose **Flag every event from this IP**, then **Malicious**.

Flagging a value marks every event that has it, across all accounts, including evidence you import later. It also makes
the address an indicator. To mark one event only, open it and use **Flag malicious** in its detail panel.

### Other ways to search

- **Text search** looks in the raw record, so it finds things no column shows. Commas mean "any of":
  `exfil-mail.test, partner-payments.example`.
- **Right-click a column header** to filter it by value, with counts. The pattern box takes `*` as a wildcard and `!`
  to exclude: `*@contoso.example, !admin*`.
- **Right-click a cell** for **Filter by this value** or **Exclude this value**.
- **Drag across the chart** to zoom to that time range. The markers below it are findings; click one to open it.

![A column filter: every operation with its count, exclude, and a pattern box](images/column-filter.webp)

## Tag it, say why, put it on the timeline

![Animation: tag an event, add a note, add it to the timeline](images/tag-note-timeline.svg)

Click an event to open its detail. For the inbox rule at 09:37, the raw record shows a rule named `.` that moves mail
mentioning "invoice", "payment" or "wire" to RSS Feeds and marks it read.

- **Tag** to group events you will want to find again (`hiding-rule`). Filter on the Tags column later.
- **Add note…** to say why it matters. Write it for someone reading the case next month.
- **Add to timeline…** for the few events that tell the story. Give it a title a customer would understand, and a phase.
- **Source** names the original file and lines, for when someone asks you to prove it.

To do the same to several events, tick them and right-click one of the ticked rows.

## Pivot to what else the attacker touched

Open the address from the event's detail, or right-click it and choose **Open IP tab**.

![The IP tab: 203.0.113.2 touched Bryce, Skyler and the admin account](images/ip-tab.webp)

This is how a one-account case grows. The same address acted as **admin** on 23 August and as **Skyler Evans** in
September: two more accounts to work. The remaining rows are people Bryce's account sent mail to, not more victims.

Read the orange box before you clear anyone. It says which evidence is missing for this range, and an empty table means
nothing if the log was never collected.

## Answer "what did the attacker get?"

In Events, choose **Access (all malicious)**. It counts what was reached through everything you flagged malicious.

![Animation: one flagged address gives 0 emails read, a second gives 62](images/what-if.svg)

**The answer is only as complete as your flags.** With one address flagged, Access says 0 emails were read. But Bryce's
Accounts row listed another address, `203.0.113.4`, that never signed in. Type it in the **What if…** box and choose
**Try**: 62 emails.

A what-if is only a preview. When you are satisfied, flag the address in Events so it counts. Do the same for
`203.0.113.1`, where the first sign-in came from.

![Access with every attacker address flagged](images/access.webp)

The notes under the tiles list what Microsoft doesn't log, such as attachments opened in Outlook. Carry those limits into
your report.

## Decide each finding

![Review, Findings: the undecided findings of one account, with a reason and the decision buttons](images/findings.webp)

Open **Review** and choose **Findings**. Undecided findings come first, worst first. Pick one, read its facts, evidence
and guidance, write what convinced you in **Reason**, then choose:

- **Confirm**: it happened and it is hostile. Only confirmed findings go in the report, with your reason.
- **Benign**: it happened and it is legitimate, such as a rule the user made.
- **False positive**: the rule is wrong here.
- **Needs more data**: you can't tell yet. It stays in the undecided list.

After you close a finding, Sparrow moves to the next one. **Reopen** undoes a decision; the history keeps both. If an
agent has already decided a finding, accept or discard that first: Sparrow never writes over it.

## Ask your own questions in SQL

![The SQL screen: a built-in query listing inbox rules that hide or forward mail](images/sql.webp)

**SQL** comes with a built-in notebook of common questions. Pick one, then **Run**. Queries only read, so you can't damage
the case. Save your own in a notebook for the case with **Save as…**. A `[name]` in a query is a blank to fill in first.

## The other screens

- **Devices** lists devices seen on a malicious address. Right-click one to record what you did about it.
- **Tables** browses the raw evidence tables, such as inbox rules or OAuth grants, with filters.
- **Highlights** colours matching values in the grids. The sets you make stay on your computer, outside the case. The
  case's indicators are coloured too, including addresses you flag malicious.

## Things that catch people out

- **The same action can appear twice, hours apart.** Bryce's fraudulent message shows as `Send` at 10:27 in `ual` and
  12:27 in `mailbox_audit`. It is one message. That mailbox audit export carries times without a zone, and here they are
  the collecting computer's local time. Trust the `ual` time, and compare message ids before you count two.
- **No event is not the same as no activity.** Check the coverage box on the account's tab first.

Next: [Work with an AI agent](3-work-with-an-agent.md)
