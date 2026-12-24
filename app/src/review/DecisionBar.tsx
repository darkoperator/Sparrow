// The analyst's own decision on a finding. An agent's decision nobody has reviewed is never written over: the backend
// refuses it, and here the buttons give way to a pointer to the queue.
import { useState } from "react";
import { findingSetStatus, isCmdError, type FindingRow, type FindingStatus } from "../api";
import { displaySafe } from "../text";

export const STATUS_LABEL: Record<string, string> = {
  new: "New",
  in_review: "In review",
  confirmed: "Confirmed",
  false_positive: "False positive",
  benign: "Benign",
  needs_more_data: "Needs more data",
};

export const statusLabel = (s: string) => STATUS_LABEL[s] ?? s;

const CHOICES: { status: FindingStatus; label: string; needsReason: boolean; about: string }[] = [
  { status: "confirmed", label: "Confirm", needsReason: true, about: "It happened and it is hostile. The report lists it" },
  { status: "benign", label: "Benign", needsReason: true, about: "It happened and it is legitimate" },
  { status: "false_positive", label: "False positive", needsReason: true, about: "The rule is wrong here: it did not happen as described" },
  { status: "needs_more_data", label: "Needs more data", needsReason: false, about: "Undecided until more evidence is collected" },
];

interface Props {
  finding: FindingRow;
  /** Why the analyst cannot write now, or null. */
  blocked: string | null;
  /** A colleague's decision on this finding from an imported bundle, still open in the queue. */
  shared: { by: string; status: string } | null;
  onDecided: (finding: FindingRow, status: FindingStatus) => void;
  /** Show this finding in the review queue. */
  onReview: () => void;
}

/** Give it a `key` of the finding's id: the reason typed for one finding must not follow to the next. */
export default function DecisionBar({ finding: f, blocked, shared, onDecided, onReview }: Props) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const why = reason.trim();

  if (f.review_state === "pending_review") {
    return (
      <p className="fd-decided">
        {displaySafe(`${f.decided_by ?? "An agent"} set this to ${statusLabel(f.status)}. Accept or discard that first.`)}{" "}
        <button className="btn" onClick={onReview}>
          Go to its review
        </button>
      </p>
    );
  }

  const decide = async (status: FindingStatus) => {
    if (busy || blocked !== null) return;
    setBusy(true);
    setError(null);
    try {
      await findingSetStatus(f.finding_id, status, why === "" ? undefined : why);
      setReason("");
      onDecided(f, status);
    } catch (e) {
      setError(isCmdError(e) ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fd-decide">
      {shared !== null && (
        <p className="fd-decided">
          {displaySafe(`${shared.by} shared a decision on this finding: ${statusLabel(shared.status)}. Look at it first: it can no longer be accepted once you decide here.`)}{" "}
          <button className="btn" onClick={onReview}>
            Go to its review
          </button>
        </p>
      )}
      {f.status !== "new" && (
        <p className="fd-decided">
          <strong>{displaySafe(statusLabel(f.status))}</strong>
          {displaySafe(
            `${f.decided_by ? ` by ${f.decided_by}` : ""}${f.reviewed_by && f.reviewed_by !== f.decided_by ? `, accepted by ${f.reviewed_by}` : ""}${f.disposition_reason ? `: ${f.disposition_reason}` : ""}`,
          )}
        </p>
      )}
      <div className="actions">
        <label>
          Reason{" "}
          <input
            value={reason}
            placeholder="What shows it? Kept with your decision"
            disabled={blocked !== null}
            onChange={(e) => setReason(e.target.value)}
          />
        </label>
        {CHOICES.map((c) => (
          <button
            key={c.status}
            className={c.status === "confirmed" ? "btn btn-primary" : "btn"}
            disabled={blocked !== null || busy || (c.needsReason && why === "")}
            title={blocked ?? (c.needsReason && why === "" ? "Write a reason first" : c.about)}
            onClick={() => void decide(c.status)}
          >
            {c.label}
          </button>
        ))}
        {f.status !== "new" && (
          <button
            className="btn"
            disabled={blocked !== null || busy}
            title={blocked ?? "Back to New: undecided"}
            onClick={() => void decide("new")}
          >
            Reopen
          </button>
        )}
      </div>
      {error !== null && <div role="alert">{displaySafe(error)}</div>}
    </div>
  );
}
