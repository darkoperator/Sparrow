// Every finding of the case, for the analyst's own decisions: undecided first, then an agent's waiting for review, then
// the decided ones. After a decision the next undecided finding is selected, so a list can be worked from the top.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { findingsList, isCmdError, reviewQueue, type FindingRow, type FindingStatus, type QueueItem } from "../api";
import { isoSeconds } from "../events/columns";
import { useOnDataChanged, useRefreshBadges, useWriteBlocked } from "../shell/nav";
import { displaySafe } from "../text";
import BlockedNote from "./BlockedNote";
import DecisionBar, { statusLabel } from "./DecisionBar";
import FindingDetail from "./FindingDetail";
import "./review.css";

type GroupId = "open" | "pending" | "decided";
const GROUPS: { id: GroupId; name: string }[] = [
  { id: "open", name: "Undecided" },
  { id: "pending", name: "Decided by an agent, waiting for review" },
  { id: "decided", name: "Decided" },
];

/** Rows of a group drawn at first, and added by each "Show more". */
export const GROUP_ROWS = 200;

const CLOSED = ["confirmed", "false_positive", "benign"];

function groupOf(f: FindingRow): GroupId {
  if (f.review_state === "pending_review") return "pending";
  return CLOSED.includes(f.status) ? "decided" : "open";
}

/** Beside its severity text always, so colour is never the only cue. */
function tone(severity: string): string {
  const s = severity.toLowerCase();
  return s === "critical" || s === "high" ? "mal" : s === "medium" ? "sus" : s === "low" ? "accent" : "muted";
}

/** The decisions colleagues shared on findings, still open in the queue. */
function sharedOf(queue: QueueItem[]): Map<string, { by: string; status: string }> {
  const out = new Map<string, { by: string; status: string }>();
  for (const q of queue) {
    if (q.source === "proposal" && q.item.kind === "finding") out.set(q.item.finding_id, { by: q.source_analyst, status: q.item.status });
  }
  return out;
}

const errorText = (e: unknown) => (isCmdError(e) ? e.message : String(e));

interface Props {
  canWrite: boolean;
  /** Show only this account's findings; the shell owns it. */
  accountFilter: string | null;
  onClearFilter?: () => void;
  /** The finding to show first. */
  initial: string | null;
  /** Show this finding in the review queue. */
  onReview: (findingId: string) => void;
  /** The switch between the queue and the findings. */
  views: ReactNode;
}

export default function Findings({ canWrite, accountFilter, onClearFilter, initial, onReview, views }: Props) {
  const [rows, setRows] = useState<FindingRow[] | null>(null);
  const [shared, setShared] = useState<ReturnType<typeof sharedOf>>(new Map());
  const [shown, setShown] = useState<Record<GroupId, number>>({ open: GROUP_ROWS, pending: GROUP_ROWS, decided: GROUP_ROWS });
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(initial);
  // Bumped with every reload of the list: the open finding is read again too.
  const [version, setVersion] = useState(0);
  const writeBlocked = useWriteBlocked();
  const blocked = canWrite ? null : (writeBlocked ?? "Changes are not possible in this case now");
  const refreshBadges = useRefreshBadges();

  // Only the answer to the latest request counts (a filter change, a reload while one runs).
  const token = useRef(0);
  const load = useCallback(() => {
    const mine = ++token.current;
    return Promise.all([findingsList(accountFilter ?? undefined), reviewQueue()]).then(
      ([p, queue]) => {
        if (mine !== token.current) return null;
        setRows(p);
        setShared(sharedOf(queue));
        setError(null);
        setVersion((v) => v + 1);
        return p;
      },
      (e: unknown) => {
        if (mine === token.current) setError(errorText(e));
        return null;
      },
    );
  }, [accountFilter]);
  useEffect(() => {
    void load();
    return () => {
      token.current += 1;
    };
  }, [load]);
  useOnDataChanged(() => void load());

  const groups = useMemo(
    () =>
      GROUPS.map((g) => ({ ...g, rows: (rows ?? []).filter((f) => groupOf(f) === g.id) })).filter((g) => g.rows.length > 0),
    [rows],
  );
  const flat = useMemo(() => groups.flatMap((g) => g.rows), [groups]);
  // What is drawn: the keys move over it, and one row of it takes the Tab key.
  const drawn = useMemo(() => groups.flatMap((g) => g.rows.slice(0, shown[g.id])), [groups, shown]);
  const tabStop = drawn.some((f) => f.finding_id === selected) ? selected : drawn[0]?.finding_id;
  const openCount = flat.filter((f) => groupOf(f) === "open").length;

  const select = (id: string) => {
    setSelected(id);
    setNotice(null);
  };

  const decided = async (f: FindingRow, status: FindingStatus) => {
    const before = flat.filter((x) => groupOf(x) === "open").map((x) => x.finding_id);
    const at = before.indexOf(f.finding_id);
    setNotice(`${statusLabel(status)}: ${f.title}`);
    refreshBadges();
    const next = await load();
    // Closing an undecided finding moves on to the next one; changing a decision, or leaving it open, stays on it.
    if (!next || at < 0 || !CLOSED.includes(status)) return;
    const left = new Set(next.filter((x) => groupOf(x) === "open").map((x) => x.finding_id));
    const following = [...before.slice(at + 1), ...before.slice(0, at).reverse()].find((id) => left.has(id));
    // Not when the analyst has already chosen another one meanwhile.
    if (following !== undefined) setSelected((cur) => (cur === f.finding_id ? following : cur));
  };

  /** Up and down move and select; Enter and Space select. */
  const onOptionKey = (ev: React.KeyboardEvent<HTMLLIElement>) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      ev.currentTarget.click();
      return;
    }
    if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
    ev.preventDefault();
    const options = [...(ev.currentTarget.closest(".queue-list")?.querySelectorAll<HTMLElement>('[role="option"]') ?? [])];
    const to = options[options.indexOf(ev.currentTarget) + (ev.key === "ArrowDown" ? 1 : -1)];
    to?.focus();
    to?.click();
  };

  // j/k move; never while typing, with a modifier, or under a dialog or menu.
  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if ((ev.key !== "j" && ev.key !== "k") || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      const t = ev.target;
      if (t instanceof HTMLElement && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      if (document.querySelector('[role="dialog"], [role="menu"]')) return;
      const at = drawn.findIndex((f) => f.finding_id === selected);
      const to = drawn[ev.key === "j" ? Math.min(at + 1, drawn.length - 1) : Math.max(at - 1, 0)];
      if (to) {
        setSelected(to.finding_id);
        setNotice(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawn, selected]);

  return (
    <section className="review-queue" aria-label="Findings">
      <div className="rq-pane">
        <div className="rq-head">
          <h2>Findings</h2>
          {rows && <span className="rq-count">{`${openCount} undecided of ${flat.length}`}</span>}
        </div>
        {views}
        {accountFilter !== null && (
          <div className="filter-chip">
            <span title={`Account: ${displaySafe(accountFilter)}`}>Account: {displaySafe(accountFilter)}</span>
            <button onClick={onClearFilter}>Show all</button>
          </div>
        )}
        {error !== null && <div role="alert">{displaySafe(error)}</div>}
        {notice !== null && <div role="status">{displaySafe(notice)}</div>}
        <div className="queue-list">
          {rows && flat.length === 0 && (
            <p className="rq-empty">{accountFilter === null ? "This case has no findings." : "No findings for this account."}</p>
          )}
          {groups.map((g) => (
            <div key={g.id} className="rq-group">
              <h3>{`${g.name} (${g.rows.length})`}</h3>
              <ul role="listbox" aria-label={g.name}>
                {g.rows.slice(0, shown[g.id]).map((f) => (
                  <li
                    key={f.finding_id}
                    role="option"
                    aria-selected={f.finding_id === selected}
                    data-testid={`finding-${f.finding_id}`}
                    className={`queue-item rq-tone-${tone(f.severity)}${f.finding_id === selected ? " selected" : ""}`}
                    tabIndex={f.finding_id === tabStop ? 0 : -1}
                    onClick={() => select(f.finding_id)}
                    onKeyDown={onOptionKey}
                  >
                    <span className="rq-bar" aria-hidden="true" />
                    <div className="rq-body">
                      <div className="rq-row-head">
                        <strong className="rq-title" title={displaySafe(f.title)}>
                          {displaySafe(f.title)}
                        </strong>{" "}
                        <span className="tag rq-tag">{displaySafe(f.severity)}</span>
                      </div>
                      <div className="meta" title={displaySafe(f.actor_upn ?? "")}>
                        {displaySafe(`${f.actor_upn ?? "no account"} · ${f.first_seen ? isoSeconds(f.first_seen) : "no time"}`)}
                      </div>
                      {f.status !== "new" && (
                        <div className="reason" title={displaySafe(f.disposition_reason ?? "")}>
                          {displaySafe(`${statusLabel(f.status)}${f.disposition_reason ? `: ${f.disposition_reason}` : ""}`)}
                        </div>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
              {g.rows.length > shown[g.id] && (
                <button className="btn rq-more" onClick={() => setShown((n) => ({ ...n, [g.id]: n[g.id] + GROUP_ROWS }))}>
                  {`Show more (${g.rows.length - shown[g.id]} left)`}
                </button>
              )}
            </div>
          ))}
        </div>
        <div className="rq-keys">
          <span><kbd>j</kbd> <kbd>k</kbd> move</span>
        </div>
      </div>
      <div className="queue-detail">
        {selected !== null ? (
          <FindingDetail
            findingId={selected}
            version={version}
            head={(f) => (
              <>
                <div className="rq-detail-title">{displaySafe(f.title)}</div>
                <DecisionBar
                  key={f.finding_id}
                  finding={f}
                  blocked={blocked}
                  shared={shared.get(f.finding_id) ?? null}
                  onDecided={(x, status) => void decided(x, status)}
                  onReview={() => onReview(f.finding_id)}
                />
                <BlockedNote reason={blocked} />
              </>
            )}
          />
        ) : (
          <p className="rq-empty">Select a finding (j/k) to see its evidence and decide it.</p>
        )}
      </div>
    </section>
  );
}
