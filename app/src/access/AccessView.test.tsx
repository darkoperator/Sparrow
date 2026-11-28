import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AccessAccount, AccessReport } from "../api";

vi.mock("../api", async (orig) => ({
  ...(await orig<typeof import("../api")>()),
  accessReport: vi.fn(),
  exportAccessCsv: vi.fn(),
}));
const dialogSave = vi.fn();
vi.mock("@tauri-apps/plugin-dialog", () => ({ save: (...a: unknown[]) => dialogSave(...a) }));

import * as api from "../api";
import AccessView from "./AccessView";
import { A, account, item, NEVER, ORDER, tile } from "./testData";

function load(a: AccessAccount, pending = 0) {
  const r: AccessReport = { accounts: [a], pending_flags: pending, preview: false, never_logged: NEVER };
  vi.mocked(api.accessReport).mockResolvedValue(r);
}

/** The reviewed answer for the plain request, a preview (one pending item, one what-if scope value) otherwise. */
function loadWithPreview() {
  const reviewed = account({ items: [item({})], tiles: ORDER.map((c) => tile(c, c === "mail_read" ? { direct: 1 } : {})) });
  const preview = account({
    scope: [
      ...reviewed.scope,
      { kind: "ip", value: "198.51.100.7", basis: "adhoc", windows: [{ start: "2026-10-23T18:00:00Z", end: "2026-10-23T19:00:00Z" }] },
    ],
    items: [item({}), item({ record_key: "r2", basis: "pending", item: "Payroll" }), item({ record_key: "r3", basis: "adhoc", item: "Wire" })],
    tiles: ORDER.map((c) => tile(c, c === "mail_read" ? { direct: 3, pending: 1, adhoc: 1 } : {})),
  });
  vi.mocked(api.accessReport).mockImplementation(async (_a, p) =>
    p
      ? { accounts: [preview], pending_flags: 1, preview: true, never_logged: NEVER }
      : { accounts: [reviewed], pending_flags: 1, preview: false, never_logged: NEVER },
  );
}

beforeEach(() => {
  vi.mocked(api.accessReport).mockReset();
  vi.mocked(api.exportAccessCsv).mockReset().mockResolvedValue(null);
  dialogSave.mockReset();
});

describe("AccessView for an account", () => {
  it("shows_seven_tiles_with_counts", async () => {
    const tiles = ORDER.map((c) => tile(c));
    tiles[0] = tile("mail_read", { direct: 48, by_time: 3, qualifier: "3 folders · 4.1 MB", none_seen: false });
    load(account({ tiles }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const grid = await screen.findByRole("list", { name: "What the attacker reached" });
    const cards = within(grid).getAllByRole("listitem");
    expect(cards.map((c) => c.getAttribute("aria-label"))).toEqual([
      "Emails read", "Emails sent", "Attachments", "SharePoint / OneDrive", "Teams", "Copilot", "Other apps",
    ]);
    expect(cards[0]).toHaveTextContent("48");
    expect(cards[0]).toHaveTextContent("· 3 by time");
    expect(cards[0]).toHaveTextContent("3 folders · 4.1 MB");
    expect(api.accessReport).toHaveBeenCalledWith(A, null);
    expect(screen.getByText("ip 203.0.113.45")).toHaveAttribute("title", "2026-10-23T16:38:51Z to 2026-10-23T17:45:09Z");
  });

  it("marks_time_rows", async () => {
    load(account({ items: [item({ record_key: "r1" }), item({ record_key: "r2", attribution: "time", item: "Board" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).not.toHaveTextContent("by time");
    expect(rows[1]).toHaveTextContent("by time");
  });

  it("none_seen_only_when_covered", async () => {
    const tiles = ORDER.map((c) => tile(c));
    tiles[4] = tile("teams", { none_seen: false, coverage: { status: "partial", reason: "UAL partial: Teams operations of this account may not have been collected", remediation: null } });
    tiles[5] = tile("copilot", { none_seen: false, coverage: { status: "not_licensed", reason: "no licence", remediation: null } });
    // As the core: a reason line per category whose source was not collected, then the never-logged gaps.
    load(account({ tiles, gaps: ["Teams: UAL partial: Teams operations of this account may not have been collected", "Copilot: no licence"] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const grid = await screen.findByRole("list", { name: "What the attacker reached" });
    const card = (n: string) => within(grid).getByRole("listitem", { name: n });
    expect(card("Emails sent")).toHaveTextContent("none seen");
    expect(card("Teams")).not.toHaveTextContent("none seen");
    expect(card("Teams")).toHaveTextContent("partial");
    expect(card("Copilot")).toHaveTextContent("not licensed");
    const coverage = screen.getByRole("region", { name: "Coverage" });
    expect(coverage).toHaveTextContent("UAL partial: Teams operations of this account may not have been collected");
    expect(coverage).toHaveTextContent("Teams chats read in the Teams app are not audited");
  });

  it("shows_the_note_for_other_peoples_data", async () => {
    load(account({ items: [item({ category: "mail_sent", action: "sent as", owner: "ceo@contoso.example", note: "sent as ceo@contoso.example" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails sent" });
    expect(table).toHaveTextContent("sent as ceo@contoso.example");
  });

  it("no_scope_shows_the_message", async () => {
    load(account({ scope: [], items: [] }), 2);
    render(<AccessView scope={{ kind: "account", value: A }} />);
    expect(await screen.findByText("No malicious sessions or IPs are flagged for this account.")).toBeInTheDocument();
    expect(screen.getByText("2 malicious flags are waiting for review; they count once accepted.")).toBeInTheDocument();
  });

  it("export_csv_saves_this_account", async () => {
    const user = userEvent.setup();
    load(account({ items: [item({})] }));
    dialogSave.mockResolvedValue("/out/jdoe-access.csv");
    render(<AccessView scope={{ kind: "account", value: A }} />);
    await user.click(await screen.findByRole("button", { name: "Export CSV" }));
    expect((dialogSave.mock.calls[0][0] as { defaultPath: string }).defaultPath).toMatch(new RegExp(`^access-${A}-\\d{4}-\\d{2}-\\d{2}\\.csv$`));
    expect(api.exportAccessCsv).toHaveBeenCalledWith("/out/jdoe-access.csv", A, null);
    expect(await screen.findByRole("status")).toHaveTextContent("/out/jdoe-access.csv");
  });

  it("shows_the_message_id_when_there_is_no_subject_and_the_client_as_a_tooltip", async () => {
    load(account({ items: [item({ item: null, item_id: "<a@x>", client: "Client=OWA;Mozilla/5.0" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    const row = within(table).getAllByRole("row")[1];
    expect(within(row).getByText("<a@x>")).toBeInTheDocument();
    expect(row.querySelector('td[title="Client=OWA;Mozilla/5.0"]')).not.toBeNull();
  });

  it("the_item_column_filter_finds_a_subjectless_item_by_its_message_id", async () => {
    load(account({ items: [item({ record_key: "a", item: null, item_id: "<a@x>" }), item({ record_key: "b", item: "Q3 invoices" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(2);
    fireEvent.contextMenu(within(table).getByRole("columnheader", { name: /Item/ }));
    const panel = screen.getByRole("group", { name: "Filter Item" });
    fireEvent.change(within(panel).getByRole("textbox", { name: "Contains" }), { target: { value: "<a@x>" } });
    fireEvent.click(within(panel).getByRole("button", { name: "Apply" }));
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(1);
    expect(within(rows[0]).getByText("<a@x>")).toBeInTheDocument();
  });

  it("shows_the_message_id_once_when_the_item_is_the_id", async () => {
    load(account({ items: [item({ category: "other", record_key: "o1", item: "<o@x>", item_id: "<o@x>" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    expect(await screen.findAllByText("<o@x>")).toHaveLength(1);
  });

  it("hides_a_plain_file_type_but_shows_a_folder_with_the_device", async () => {
    load(account({ items: [
      item({ category: "file", record_key: "f1", item: "a.docx", object_type: "file", device: "LAPTOP-1" }),
      item({ category: "file", record_key: "f2", item: "dir", object_type: "folder", device: null }),
    ] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    expect(await screen.findByText("LAPTOP-1")).toBeTruthy();
    expect(screen.queryByText("file · LAPTOP-1")).toBeNull();
    expect(screen.getByText("folder")).toBeTruthy();
  });

  it("puts_a_real_newline_between_the_app_id_and_the_client_in_the_tooltip", async () => {
    load(account({ items: [item({ app: "app-9", app_name: "Outlook", client: "Client=OWA" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    const td = within(table).getByText("Outlook").closest("td");
    expect(td?.getAttribute("title")).toBe("app-9\nClient=OWA");
  });

  it("marks_a_throttled_read_and_only_that", async () => {
    load(account({ items: [item({ record_key: "t1", throttled: true }), item({ record_key: "t2", item: "Other", throttled: false })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(within(table).getAllByText("throttled: treat the mailbox as fully read")).toHaveLength(1);
  });

  it("shows_a_sent_items_attachments_and_a_files_type_and_device", async () => {
    load(account({ items: [
      item({ category: "mail_sent", record_key: "s1", action: "sent", attachments: "inv.pdf (1024b)" }),
      item({ category: "file", record_key: "f1", item: "plan.docx", object_type: "folder", device: "LAPTOP-1" }),
    ] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    expect(await screen.findByText("attachments: inv.pdf (1024b)")).toBeTruthy();
    expect(screen.getByText("folder · LAPTOP-1")).toBeTruthy();
  });

  it("renders_duplicate_looking_rows_each", async () => {
    const twin = item({ category: "copilot", record_key: "c1", item: "Q3.docx", location: null, action: "Read" });
    load(account({ items: [twin, { ...twin }] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Copilot" });
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(2);
  });

  it("pages_long_tables", async () => {
    const user = userEvent.setup();
    const many = Array.from({ length: 450 }, (_, n) => item({ record_key: `r${n}` }));
    load(account({ items: many }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(200);
    await user.click(screen.getByRole("button", { name: "Show 200 more of Emails read (250 hidden)" }));
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(400);
    await user.click(screen.getByRole("button", { name: "Show 50 more of Emails read (50 hidden)" }));
    expect(within(table).getAllByRole("row").slice(1)).toHaveLength(450);
    expect(screen.queryByRole("button", { name: /^Show \d+ more of Emails read/ })).toBeNull();
  });

  it("a_long_recipient_list_shows_three_then_expands", async () => {
    const user = userEvent.setup();
    const to = Array.from({ length: 500 }, (_, n) => `staff${n}@contoso.example`).join("; ");
    load(account({ items: [item({ to })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(table).toHaveTextContent("staff0@contoso.example; staff1@contoso.example; staff2@contoso.example");
    expect(table).not.toHaveTextContent("staff3@contoso.example");
    await user.click(within(table).getByRole("button", { name: "+497 more recipients" }));
    expect(table).toHaveTextContent("staff499@contoso.example");
    await user.click(within(table).getByRole("button", { name: "Show fewer recipients" }));
    expect(table).not.toHaveTextContent("staff3@contoso.example");
  });

  it("recipients_split_only_on_the_cores_separator", async () => {
    // The core joins with "; "; a bare ";" inside one value is evidence text, not a separator.
    load(account({ items: [item({ to: "a@x.example; b;c@x.example; d@x.example; e@x.example" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(table).toHaveTextContent("a@x.example; b;c@x.example; d@x.example");
    expect(within(table).getByRole("button", { name: "+1 more recipients" })).toBeInTheDocument();
  });

  it("a_short_recipient_list_has_no_toggle", async () => {
    load(account({ items: [item({ to: "a@contoso.example; b@contoso.example; c@contoso.example" })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(table).toHaveTextContent("a@contoso.example; b@contoso.example; c@contoso.example");
    expect(within(table).queryByRole("button", { name: /recipients/ })).toBeNull();
  });

  it("no_scope_still_shows_tiles_and_coverage", async () => {
    const tiles = ORDER.map((c) => tile(c, { none_seen: false, coverage: { status: "available_not_collected", reason: "run a Purview export", remediation: null } }));
    load(account({ scope: [], items: [], tiles, gaps: ["Emails read: run a Purview export"] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    expect(await screen.findByText("No malicious sessions or IPs are flagged for this account.")).toBeInTheDocument();
    const grid = screen.getByRole("list", { name: "What the attacker reached" });
    expect(within(grid).getByRole("listitem", { name: "Emails read" })).toHaveTextContent("not collected");
    expect(screen.getByRole("region", { name: "Coverage" })).toHaveTextContent("run a Purview export");
  });

  it("mail_tables_show_sent_time_and_size", async () => {
    load(account({ items: [item({ item_time: "2026-10-21T16:17:57Z", size_bytes: 93862 })] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const table = await screen.findByRole("table", { name: "Emails read" });
    expect(within(table).getByRole("columnheader", { name: "Sent (UTC)" })).toBeInTheDocument();
    expect(table).toHaveTextContent("2026-10-21T16:17:57Z");
    expect(table).toHaveTextContent("91.7 KB");
  });

  it("a_sync_only_tile_is_highlighted", async () => {
    const tiles = ORDER.map((c) => tile(c));
    tiles[0] = tile("mail_read", { qualifier: "1 folder synced", none_seen: false });
    load(account({ tiles }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const grid = await screen.findByRole("list", { name: "What the attacker reached" });
    expect(within(grid).getByRole("listitem", { name: "Emails read" })).toHaveClass("access-tile-hit");
  });

  it("an_export_notice_stays_with_its_account", async () => {
    const user = userEvent.setup();
    load(account({ items: [item({})] }));
    let resolve!: (p: string) => void;
    dialogSave.mockReturnValue(new Promise<string>((r) => (resolve = r)));
    const view = render(<AccessView scope={{ kind: "account", value: A }} />);
    await user.click(await screen.findByRole("button", { name: "Export CSV" }));
    load(account({ account: "bob@contoso.example", items: [item({})] }));
    view.rerender(<AccessView scope={{ kind: "account", value: "bob@contoso.example" }} />);
    resolve("/out/a.csv");
    await screen.findByRole("button", { name: "Export CSV" });
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("preview_toggle_shows_the_banner_and_labels", async () => {
    loadWithPreview();
    const user = userEvent.setup();
    render(<AccessView scope={{ kind: "account", value: A }} />);
    await screen.findByRole("table", { name: "Emails read" });
    expect(screen.queryByText(/^PREVIEW/)).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: "Include pending agent flags" }));
    expect(api.accessReport).toHaveBeenLastCalledWith(A, { include_pending: true, adhoc: [] });
    const banner = await screen.findByText(/^PREVIEW: includes pending agent flags; not the reviewed answer/);
    // Inside the section, so a screenshot of it carries the banner.
    expect(screen.getByRole("region", { name: "Access" })).toContainElement(banner);
    const rows = within(screen.getByRole("table", { name: "Emails read" })).getAllByRole("row");
    expect(rows[2]).toHaveTextContent("PENDING");
    expect(rows[3]).toHaveTextContent("WHAT-IF");
    expect(rows[1]).not.toHaveTextContent(/PENDING|WHAT-IF/);
    expect(screen.getByRole("listitem", { name: "Emails read" })).toHaveTextContent("1 pending");
    expect(screen.getByRole("listitem", { name: "Emails read" })).toHaveTextContent("1 what-if");
    expect(within(screen.getByRole("list", { name: "Scope" })).getByText(/WHAT-IF ip 198\.51\.100\.7/)).toBeInTheDocument();
    // A table seen on its own (scrolled past the banner) still says so in its heading.
    expect(screen.getByRole("heading", { name: /Emails read \(3 events\)/ })).toHaveTextContent("PREVIEW");
    // Off again: the reviewed answer, no banner.
    await user.click(screen.getByRole("checkbox", { name: "Include pending agent flags" }));
    expect(api.accessReport).toHaveBeenLastCalledWith(A, null);
    await screen.findByRole("table", { name: "Emails read" });
    expect(screen.queryByText(/^PREVIEW/)).toBeNull();
  });

  it("what_if_value_requests_the_preview", async () => {
    loadWithPreview();
    const user = userEvent.setup();
    render(<AccessView scope={{ kind: "account", value: A }} />);
    await screen.findByRole("table", { name: "Emails read" });
    await user.selectOptions(screen.getByRole("combobox", { name: "What-if kind" }), "session");
    await user.type(screen.getByRole("textbox", { name: "What if" }), "4f1c8d3e-1111-4222-8333-444455559a2e{Enter}");
    expect(api.accessReport).toHaveBeenLastCalledWith(A, {
      include_pending: false,
      adhoc: [{ kind: "session", value: "4f1c8d3e-1111-4222-8333-444455559a2e" }],
    });
    expect(await screen.findByText(/^PREVIEW: includes what-if session 4f1c8d3e/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Clear what-if" }));
    expect(api.accessReport).toHaveBeenLastCalledWith(A, null);
  });

  it("preview_export_names_the_file_preview", async () => {
    loadWithPreview();
    dialogSave.mockResolvedValue("/out/p.csv");
    const user = userEvent.setup();
    render(<AccessView scope={{ kind: "account", value: A }} />);
    await screen.findByRole("table", { name: "Emails read" });
    await user.click(screen.getByRole("checkbox", { name: "Include pending agent flags" }));
    await screen.findByText(/^PREVIEW/);
    await user.click(screen.getByRole("button", { name: "Export CSV" }));
    const opts = dialogSave.mock.calls[0][0] as { defaultPath: string };
    expect(opts.defaultPath).toMatch(new RegExp(`^access-${A}-PREVIEW-\\d{4}-\\d{2}-\\d{2}\\.csv$`));
    expect(api.exportAccessCsv).toHaveBeenCalledWith("/out/p.csv", A, { include_pending: true, adhoc: [] });
  });

  it("preview_is_off_when_the_tab_reopens", async () => {
    loadWithPreview();
    const user = userEvent.setup();
    const { unmount } = render(<AccessView scope={{ kind: "account", value: A }} />);
    await screen.findByRole("table", { name: "Emails read" });
    await user.click(screen.getByRole("checkbox", { name: "Include pending agent flags" }));
    await screen.findByText(/^PREVIEW/);
    unmount();
    render(<AccessView scope={{ kind: "account", value: A }} />);
    await screen.findByRole("table", { name: "Emails read" });
    expect(screen.getByRole("checkbox", { name: "Include pending agent flags" })).not.toBeChecked();
    expect(screen.queryByText(/^PREVIEW/)).toBeNull();
    expect(api.accessReport).toHaveBeenLastCalledWith(A, null);
  });

  it("shows_the_never_logged_gaps_from_the_report", async () => {
    load(account({ gaps: ["Copilot: no licence"] }));
    render(<AccessView scope={{ kind: "account", value: A }} />);
    const coverage = await screen.findByRole("region", { name: "Coverage" });
    const lines = within(coverage).getAllByRole("listitem").map((l) => l.textContent);
    expect(lines).toEqual(["Copilot: no licence", NEVER[0]]);
  });
});
