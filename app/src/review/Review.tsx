// The Review screen: the queue of decisions waiting for the analyst, or every finding for the analyst's own decisions.
// It opens on the queue, and on the findings when nothing is waiting or the finding asked for is not in the queue.
import { useState } from "react";
import Findings from "./Findings";
import ReviewQueue from "./ReviewQueue";

interface Props {
  canWrite: boolean;
  /** Show only this account (case-insensitive); the shell owns it. */
  accountFilter?: string | null;
  onClearFilter?: () => void;
  /** Show this finding (a request from elsewhere, e.g. the events chart); `nonce` is new per request. */
  focusFinding?: { id: string; nonce: number } | null;
}

export default function Review({ canWrite, accountFilter = null, onClearFilter, focusFinding = null }: Props) {
  // The finding to open with, and whether the analyst chose the view: then an empty queue no longer changes it.
  const [view, setView] = useState<{ at: "queue" | "findings"; finding: string | null; chosen: boolean }>({
    at: "queue",
    finding: null,
    chosen: false,
  });
  // A request is followed once: switching the view by hand afterwards must not bring it back.
  const [focus, setFocus] = useState(focusFinding);
  const [seen, setSeen] = useState(focusFinding?.nonce);
  if (focusFinding && focusFinding.nonce !== seen) {
    setSeen(focusFinding.nonce);
    setFocus(focusFinding);
    setView({ at: "queue", finding: null, chosen: false });
  }
  const choose = (at: "queue" | "findings") => {
    setFocus(null);
    setView({ at, finding: null, chosen: true });
  };

  const views = (
    <div className="rq-views" role="group" aria-label="Show">
      <button aria-pressed={view.at === "queue"} onClick={() => view.at !== "queue" && choose("queue")}>
        To review
      </button>
      <button aria-pressed={view.at === "findings"} onClick={() => view.at !== "findings" && choose("findings")}>
        Findings
      </button>
    </div>
  );

  if (view.at === "findings") {
    return (
      <Findings
        canWrite={canWrite}
        accountFilter={accountFilter}
        onClearFilter={onClearFilter}
        initial={view.finding}
        onReview={(id) => {
          setFocus((f) => ({ id, nonce: (f?.nonce ?? 0) + 1 }));
          setView({ at: "queue", finding: null, chosen: true });
        }}
        views={views}
      />
    );
  }
  return (
    <ReviewQueue
      canWrite={canWrite}
      accountFilter={accountFilter}
      onClearFilter={onClearFilter}
      focusFinding={focus}
      views={views}
      onNotQueued={(id) => setView({ at: "findings", finding: id, chosen: true })}
      onNothing={() => setView((v) => (v.chosen ? v : { at: "findings", finding: null, chosen: false }))}
    />
  );
}
