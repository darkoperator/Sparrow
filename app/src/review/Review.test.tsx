import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { findingDetail as detailFixture, queue as queueFixture } from "../test/fixtures";
import type { CmdError, FindingRow, QueueItem } from "../api";

vi.mock("../api", async (orig) => ({
  ...(await orig<typeof import("../api")>()),
  reviewQueue: vi.fn(),
  findingsList: vi.fn(),
  findingDetail: vi.fn(),
  findingSetStatus: vi.fn(),
  reviewAccept: vi.fn(),
}));

import * as api from "../api";
import { DataVersionContext, FocusAnalystContext, RefreshBadgesContext, WriteBlockedContext } from "../shell/nav";
import { GROUP_ROWS } from "./Findings";
import Review from "./Review";

const base = detailFixture().finding;
const undecided = { status: "new", disposition_reason: null, decided_by: null, review_state: null, reviewed_by: null } as const;
const row = (id: string, over: Partial<FindingRow> = {}): FindingRow => ({ ...base, ...undecided, finding_id: id, title: `title ${id}`, ...over });

let rows: FindingRow[];
let queue: QueueItem[];
const m = {
  queue: vi.mocked(api.reviewQueue),
  list: vi.mocked(api.findingsList),
  detail: vi.mocked(api.findingDetail),
  set: vi.mocked(api.findingSetStatus),
};

beforeEach(() => {
  for (const f of Object.values(m)) f.mockReset();
  queue = [];
  rows = [
    row("a", { severity: "high" }),
    row("b"),
    row("c"),
    row("p", { status: "confirmed", review_state: "pending_review", decided_by: "agent:claude" }),
    row("d", { status: "benign", review_state: "accepted", decided_by: "analyst:ann", reviewed_by: "analyst:ann", disposition_reason: "known vendor" }),
  ];
  m.queue.mockImplementation(async () => queue);
  m.list.mockImplementation(async () => rows);
  m.detail.mockImplementation(async (id) => {
    const finding = rows.find((r) => r.finding_id === id);
    if (!finding) throw { kind: "decision", message: `unknown finding ${id}` } satisfies CmdError;
    return { ...detailFixture(), finding };
  });
  m.set.mockImplementation(async (id, status, reason) => {
    rows = rows.map((r) => (r.finding_id === id ? { ...r, status, disposition_reason: reason ?? null, decided_by: "analyst:dana", review_state: "accepted", reviewed_by: "analyst:dana" } : r));
    return detailFixture().audit[0];
  });
});

const item = (id: string) => screen.findByTestId(`finding-${id}`);
const reason = () => screen.getByRole("textbox", { name: "Reason" });
const button = (name: string) => screen.getByRole("button", { name });

describe("Review", () => {
  it("opens on the queue when something waits, and on the findings when nothing does", async () => {
    queue = queueFixture();
    const first = render(<Review canWrite />);
    expect(await screen.findByText("5 pending")).toBeInTheDocument();
    expect(button("To review")).toHaveAttribute("aria-pressed", "true");
    expect(m.list).not.toHaveBeenCalled();
    first.unmount();

    queue = [];
    render(<Review canWrite accountFilter="a@contoso.example" />);
    expect(await screen.findByText("3 undecided of 5")).toBeInTheDocument();
    expect(m.list).toHaveBeenCalledWith("a@contoso.example");
    expect(button("Findings")).toHaveAttribute("aria-pressed", "true");
    // Going back to the empty queue by hand stays there.
    await userEvent.setup().click(button("To review"));
    expect(await screen.findByText("Nothing to review for this account.")).toBeInTheDocument();
  });

  it("groups the findings: undecided, waiting for review, decided", async () => {
    render(<Review canWrite />);
    await item("a");
    const names = (label: string) => within(screen.getByRole("listbox", { name: label })).getAllByRole("option").map((o) => o.dataset.testid);
    expect(names("Undecided")).toEqual(["finding-a", "finding-b", "finding-c"]);
    expect(names("Decided by an agent, waiting for review")).toEqual(["finding-p"]);
    expect(names("Decided")).toEqual(["finding-d"]);
  });

  it("a finding asked for that is not in the queue opens in the findings, ready to decide", async () => {
    queue = queueFixture();
    const view = render(<Review canWrite focusFinding={{ id: "b", nonce: 1 }} />);
    expect(await screen.findByRole("button", { name: "Confirm" })).toBeInTheDocument();
    expect(await item("b")).toHaveAttribute("aria-selected", "true");
    // The queue, chosen by hand, stays: the request is not followed again.
    await userEvent.setup().click(button("To review"));
    await screen.findByText("5 pending");
    view.rerender(<Review canWrite focusFinding={{ id: "b", nonce: 1 }} />);
    await act(async () => {});
    expect(screen.getByText("5 pending")).toBeInTheDocument();
  });

  it("confirming needs a reason, records it, and moves to the next undecided finding with an empty reason", async () => {
    const user = userEvent.setup();
    const refresh = vi.fn();
    render(
      <RefreshBadgesContext.Provider value={refresh}>
        <Review canWrite />
      </RefreshBadgesContext.Provider>,
    );
    await user.click(await item("b"));
    await screen.findByRole("button", { name: "Confirm" });
    for (const n of ["Confirm", "Benign", "False positive"]) {
      expect(button(n)).toBeDisabled();
      expect(button(n)).toHaveAttribute("title", "Write a reason first");
    }
    expect(button("Needs more data")).toBeEnabled();
    await user.type(reason(), "  attacker address ");
    await user.click(button("Confirm"));
    expect(m.set).toHaveBeenCalledExactlyOnceWith("b", "confirmed", "attacker address");
    await waitFor(() => expect(screen.getByTestId("finding-c")).toHaveAttribute("aria-selected", "true"));
    expect(screen.getByText("Confirmed: title b")).toHaveAttribute("role", "status");
    expect(refresh).toHaveBeenCalled();
    expect(await screen.findByText("2 undecided of 5")).toBeInTheDocument();
    await waitFor(() => expect(reason()).toHaveValue(""));
  });

  it("a decided finding shows its decision and can be reopened, staying selected", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    await user.click(await item("d"));
    expect(await screen.findByText(/by analyst:ann: known vendor/)).toBeInTheDocument();
    await user.click(button("Reopen"));
    expect(m.set).toHaveBeenCalledExactlyOnceWith("d", "new", undefined);
    expect(await screen.findByText("4 undecided of 5")).toBeInTheDocument();
    expect(await item("d")).toHaveAttribute("aria-selected", "true");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Reopen" })).toBeNull());
  });

  it("an agent's waiting decision is not written over: it points to the queue, and selects it there", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    await user.click(await item("p"));
    expect(await screen.findByText(/agent:claude set this to Confirmed/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Benign" })).toBeNull();
    queue = queueFixture().map((q) => (q.source === "decision" && q.object_type === "finding" ? { ...q, object_id: "p" } : q));
    await user.click(button("Go to its review"));
    await waitFor(() => expect(screen.getByRole("option", { selected: true }).dataset.testid).toMatch(/^item-finding:p:/));
  });

  it("a refused decision says why and keeps the reason", async () => {
    m.set.mockRejectedValue({ kind: "decision", message: "accept or discard it first" } satisfies CmdError);
    const user = userEvent.setup();
    render(<Review canWrite />);
    await user.click(await item("a"));
    await screen.findByRole("button", { name: "Confirm" });
    await user.type(reason(), "why");
    await user.click(button("Confirm"));
    expect(await screen.findByRole("alert")).toHaveTextContent("accept or discard it first");
    expect(reason()).toHaveValue("why");
  });

  it("never shows one finding's buttons while another is loading", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    await user.click(await item("a"));
    await screen.findByRole("button", { name: "Confirm" });
    m.detail.mockImplementation(() => new Promise(() => {}));
    await user.click(await item("b"));
    expect(screen.getByText("Loading…")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Confirm" })).toBeNull();
  });

  it("an agent's write reads the list again and keeps the reason being typed", async () => {
    const user = userEvent.setup();
    const at = (v: number) => (
      <DataVersionContext.Provider value={v}>
        <Review canWrite />
      </DataVersionContext.Provider>
    );
    const view = render(at(0));
    await user.click(await item("a"));
    await screen.findByRole("button", { name: "Confirm" });
    await user.type(reason(), "half a rea");
    rows = [...rows, row("e")];
    view.rerender(at(1));
    await item("e");
    expect(reason()).toHaveValue("half a rea");
  });

  it("without write access every button is off and says why, with the way to the name", async () => {
    const user = userEvent.setup();
    const focus = vi.fn();
    render(
      <WriteBlockedContext.Provider value="The analyst name is not set">
        <FocusAnalystContext.Provider value={focus}>
          <Review canWrite={false} />
        </FocusAnalystContext.Provider>
      </WriteBlockedContext.Provider>,
    );
    await user.click(await item("a"));
    expect(await screen.findByRole("button", { name: "Confirm" })).toBeDisabled();
    expect(button("Needs more data")).toBeDisabled();
    expect(screen.getByRole("note")).toHaveTextContent("The analyst name is not set");
    await user.click(button("Enter the name"));
    expect(focus).toHaveBeenCalled();
  });

  it("j and k move, but not while typing a reason", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    await item("a");
    await user.keyboard("jj");
    expect(await item("b")).toHaveAttribute("aria-selected", "true");
    await user.keyboard("k");
    expect(await item("a")).toHaveAttribute("aria-selected", "true");
    await screen.findByRole("button", { name: "Confirm" });
    await user.type(reason(), "jk");
    expect(await item("a")).toHaveAttribute("aria-selected", "true");
    expect(reason()).toHaveValue("jk");
  });

  it("the list takes the Tab key once, and the arrows move and select", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    const a = await item("a");
    expect(screen.getAllByRole("option").filter((o) => o.tabIndex === 0)).toEqual([a]);
    act(() => a.focus());
    await user.keyboard("{Enter}");
    expect(a).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{ArrowDown}");
    expect(await item("b")).toHaveFocus();
    expect(await item("b")).toHaveAttribute("aria-selected", "true");
    // Over the group's edge, and back.
    await user.keyboard("{ArrowDown}{ArrowDown}");
    expect(await item("p")).toHaveFocus();
    await user.keyboard("{ArrowUp}");
    expect(await item("c")).toHaveAttribute("aria-selected", "true");
  });

  it("a long group is drawn in parts, and none of it is out of reach", async () => {
    rows = Array.from({ length: GROUP_ROWS + 5 }, (_, i) => row(`n${i}`));
    const user = userEvent.setup();
    render(<Review canWrite />);
    expect(await screen.findByText(`${GROUP_ROWS + 5} undecided of ${GROUP_ROWS + 5}`)).toBeInTheDocument();
    expect(screen.getAllByRole("option")).toHaveLength(GROUP_ROWS);
    await user.click(button("Show more (5 left)"));
    expect(screen.getAllByRole("option")).toHaveLength(GROUP_ROWS + 5);
    expect(screen.queryByRole("button", { name: /^Show more/ })).toBeNull();
  });

  it("a colleague's shared decision on the finding is named before the analyst decides", async () => {
    const user = userEvent.setup();
    render(<Review canWrite />);
    const shared = queueFixture().filter((q) => q.source === "proposal").slice(0, 1);
    await item("a");
    queue = shared.map((q) => (q.source === "proposal" && q.item.kind === "finding" ? { ...q, item: { ...q.item, finding_id: "a" } } : q));
    // The next read of the list brings it.
    await user.click(button("To review"));
    await screen.findByText("1 pending");
    await user.click(button("Findings"));
    await user.click(await item("a"));
    expect(await screen.findByText(/analyst:ann shared a decision on this finding/)).toBeInTheDocument();
    expect(button("Needs more data")).toBeEnabled();
    await user.click(button("Go to its review"));
    await waitFor(() => expect(screen.getByRole("option", { selected: true }).dataset.testid).toMatch(/:finding:/));
  });

  it("with an account filter on, the way to a colleague's shared decision clears the filter that hides it", async () => {
    const user = userEvent.setup();
    queue = queueFixture()
      .filter((q) => q.source === "proposal" && q.item.kind === "finding")
      .slice(0, 1)
      .map((q) => (q.source === "proposal" && q.item.kind === "finding" ? { ...q, item: { ...q.item, finding_id: "a" } } : q));
    const Filtered = () => {
      const [account, setAccount] = useState<string | null>("a@contoso.example");
      return <Review canWrite accountFilter={account} onClearFilter={() => setAccount(null)} />;
    };
    render(<Filtered />);
    // The filter hides the proposal, so the screen opens on the account's findings.
    await user.click(await item("a"));
    await user.click(await screen.findByRole("button", { name: "Go to its review" }));
    await waitFor(() => expect(screen.getByRole("option", { selected: true }).dataset.testid).toMatch(/:finding:/));
    expect(button("To review")).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText(/^Account:/)).toBeNull();
  });

  it("evidence text in a title or reason is shown as text", async () => {
    rows = [row("x", { title: "<img src=x>\u202E", disposition_reason: "<b>r</b>", status: "in_review" })];
    render(<Review canWrite />);
    expect(await screen.findByText("<img src=x>\\u{202E}")).toBeInTheDocument();
    expect(document.querySelector("img, b")).toBeNull();
  });
});
