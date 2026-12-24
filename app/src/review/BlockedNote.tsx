import { useFocusAnalyst } from "../shell/nav";
import { displaySafe } from "../text";

/** Why the write buttons are off, with the way to the name prompt when a missing name is the reason. */
export default function BlockedNote({ reason }: { reason: string | null }) {
  const focusAnalyst = useFocusAnalyst();
  if (reason === null) return null;
  return (
    <p className="rq-blocked" role="note">
      {displaySafe(reason)}
      {focusAnalyst && (
        <>
          {" "}
          <button type="button" className="link" onClick={focusAnalyst}>
            Enter the name
          </button>
        </>
      )}
    </p>
  );
}
