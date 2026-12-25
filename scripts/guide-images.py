#!/usr/bin/env python3
"""Build the user guide's pictures (docs/guide/images) from window captures.

    scripts/guide-images.py CAPTURES_DIR

CAPTURES_DIR holds PNG captures of the review app at 2x (names as in STILLS and ANIMATIONS below), taken on the
synthetic `bec-aitm` case only: never on customer data. docs/DEVELOPING.md says how to take them. Needs `cwebp`.

An animation is one SVG: the captures as embedded WebP frames, with a caption, a pointer and a progress bar moved by
CSS. No script and nothing external, so it plays inside an <img> on GitHub. With "reduce motion" on, it shows its last
frame. Positions are CSS pixels of the captured window.
"""
import base64
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs/guide/images"
W, H, BAR = 1200, 723, 58  # a frame, and the caption bar under it
FADE = 0.3

# name: (capture, crop in CSS px or None for the whole window)
STILLS = {
    "import-preview": ("import-2", None),
    "import-result": ("import-4", None),
    "accounts": ("accounts", None),
    "column-filter": ("colfilter", None),
    "ip-tab": ("ip-tab", None),
    "access": ("access-final", None),
    "findings": ("findings-1", None),
    "sql": ("sql", None),
    "review": ("review-2", None),
    "review-discard": ("review-4-discard", None),
    "confirm-ai-marks": ("aimarks-2", (430, 110, 580, 290)),
    "timeline-proposed": ("timeline-1", None),
    "export-menu": ("export-menu", None),
    "share": ("share", (180, 90, 1080, 330)),
}

# A step: capture, seconds, caption, then optionally click=(x, y) the pointer goes to and clicks, box=(x, y, w, h)
# outlined. A `term` step has lines instead of a capture.
def step(shot, secs, text, click=None, box=None, term=None):
    return dict(shot=shot, secs=secs, text=text, click=click, box=box, term=term)


AGENT_TERM = [
    ("c", "# the agent, in a terminal on the same computer; the case is open in the app (output shortened)"),
    ("p", "sparrow investigate --user frances.sawyer@contoso.example --on 2026-09-07 --pad 12h --case contoso-bec.duckdb"),
    ("o", "  5885a7de-…  2026-09-07T10:30:00Z..2026-09-07T10:50:00Z  2 events"),
    ("o", "    ip 192.0.2.18   AS64498 Documentation ISP 3  DE"),
    ("w", "    ip 203.0.113.6  AS64509 Documentation Residential ISP  DE  -  NEW ip, NEW asn"),
    ("p", "sparrow mark flag --value ip=203.0.113.6 --level malicious --agent claude --case contoso-bec.duckdb"),
    ("o", "aa903ac2709bb651 value flag malicious on ip=203.0.113.6"),
    ("o", "  (decided by agent:claude for analyst:Dana Reviewer, pending review)"),
    ("p", "sparrow finding set-status 42f556975469e8a7 confirmed --reason \"Session 5885a7de moved …\" --agent claude …"),
    ("o", "42f556975469e8a7 confirmed"),
    ("o", "  (decided by agent:claude for analyst:Dana Reviewer, pending review)"),
]

ANIMATIONS = {
    "import": ("Importing a collector folder into a new case", [
        step("shot-open", 2.6, "Choose “New case from a folder…”", click=(697, 177)),
        step("import-2", 4.2, "Check what Sparrow recognised, where the case is saved, and the GeoIP folder", box=(300, 178, 670, 22)),
        step("import-3", 2.6, "The import loads each file, then profiles the case and runs detection"),
        step("import-4", 3.4, "Read the result: files imported, rows per source, and any warnings below"),
        step("events-1", 4.0, "Open the new case: every event, on one timeline"),
    ]),
    "search-and-flag": ("Narrowing the events to one account and flagging the attacker's address", [
        step("events-1", 2.4, "Start with every event: 11,409 of them"),
        step("filter-typed", 2.8, "Type an account and a time range (UTC), then Search", click=(1276, 195)),
        step("filter-done", 2.8, "123 events left. Click Time to read them oldest first", click=(80, 506)),
        step("flag-1", 3.0, "Right-click the address the attacker used", click=(1001, 636)),
        step("flag-2", 2.6, "Choose “Flag every event from this IP”", click=(1150, 586)),
        step("flag-3", 2.8, "Then Malicious", click=(860, 616)),
        step("flag-4", 4.6, "107 events flagged, and the address is now an indicator", box=(207, 108, 88, 18)),
    ]),
    "tag-note-timeline": ("Tagging an event, adding a note and putting it on the timeline", [
        step("detail-1", 3.4, "Click an event to open its detail: what happened, and the source file and lines", click=(476, 742)),
        step("detail-2-note", 3.6, "Add a tag, then a note that says why the event matters", click=(885, 350)),
        step("detail-3-timeline", 3.4, "Add it to the timeline with a plain title and a phase", click=(882, 339)),
        step("detail-4-done", 4.2, "Tag, note and timeline entry are saved with your name", box=(1033, 600, 390, 146)),
    ]),
    "what-if": ("Testing another address with the Access what-if", [
        step("access", 4.2, "With one address flagged, Access says 0 emails were read", box=(13, 176, 192, 83)),
        step("access-whatif", 5.6, "Try the second address as a what-if: 62 emails. Then flag it, so it counts", box=(13, 212, 192, 83)),
    ]),
    "agent-handoff": ("An agent records its decisions and the analyst reviews them", [
        step(None, 9.0, "The agent works the open case with the CLI. Its decisions are pending review", term=AGENT_TERM),
        step("review-1", 3.2, "They appear in the app at once, in Review", click=(250, 790)),
        step("review-2", 4.0, "Read the reason, facts and evidence, then accept or discard", click=(1282, 120)),
        step("review-3", 3.6, "Accepted: the decision is now reviewed, and the next one is up", box=(60, 54, 112, 24)),
    ]),
}


def size(png):
    head = png.read_bytes()[16:24]
    return int.from_bytes(head[:4], "big"), int.from_bytes(head[4:], "big")


def webp(png, out, crop, width, quality):
    """`crop` is in CSS px; captures are 2x."""
    x, y, w, h = (2 * v for v in crop)
    subprocess.run(["cwebp", "-quiet", "-q", str(quality), "-m", "6", "-crop", *map(str, (x, y, w, h)),
                    "-resize", str(width), "0", str(png), "-o", str(out)], check=True)


def whole(png):
    """The window without the empty strip a capture has under it."""
    w = size(png)[0] // 2
    return 0, 0, w, round(w * H / W)


def keyframes(name, points):
    return f"@keyframes {name}{{" + "".join(f"{max(0, min(100, p)):.3f}%{{{css}}}" for p, css in points) + "}"


def animation(title, steps, shots, tmp):
    total = sum(s["secs"] for s in steps)
    pc = lambda t: 100 * t / total
    css, body, t = [], [], 0.0
    pointer = [(0, "transform:translate(1080px,640px)")]
    clicks = []
    for i, s in enumerate(steps):
        end, last = t + s["secs"], i == len(steps) - 1
        if s["term"]:
            scale = 1
            lines = [f'<rect width="{W}" height="{H}" fill="#0b0e13"/>']
            slot = (s["secs"] - 1.8) / len(s["term"])
            for j, (kind, text) in enumerate(s["term"]):
                at = t + 0.3 + j * slot
                mark = '<tspan class="tp">$ </tspan>' if kind == "p" else ""
                lines.append(f'<text class="t t{kind} l{j}" x="36" y="{70 + j * 46}" xml:space="preserve">{mark}{escape(text)}</text>')
                css.append(keyframes(f"l{j}", [(0, "opacity:0"), (pc(at), "opacity:0"), (pc(at + 0.15), "opacity:1"), (100, "opacity:1")]))
                css.append(f".l{j}{{animation:l{j} {total}s linear infinite}}")
            inner = "".join(lines)
        else:
            png = shots / f'{s["shot"]}.png'
            crop = whole(png)
            scale = W / crop[2]
            webp(png, tmp / "f.webp", crop, W, 74)
            data = base64.b64encode((tmp / "f.webp").read_bytes()).decode()
            inner = f'<image width="{W}" height="{H}" href="data:image/webp;base64,{data}"/>'
        if s["box"]:
            x, y, w, h = (v * scale for v in s["box"])
            inner += f'<rect class="box" x="{x - 4:.0f}" y="{y - 4:.0f}" width="{w + 8:.0f}" height="{h + 8:.0f}" rx="7"/>'
        # Each frame fades in over the one before and stays, so there is never a gap; the loop starts again on the first.
        if i:
            css.append(keyframes(f"f{i}", [(0, "opacity:0"), (pc(t), "opacity:0"), (pc(t + FADE), "opacity:1"), (100, "opacity:1")]))
            css.append(f".f{i}{{animation:f{i} {total}s linear infinite}}")
        body.append(f'<g class="f f{i}{" last" if last else ""}">{inner}</g>')
        cap = [(0, "opacity:0"), (pc(t), "opacity:0"), (pc(t + 0.05), "opacity:1"), (pc(end), "opacity:1")]
        if i == 0:
            cap = [(0, "opacity:1"), (pc(end), "opacity:1")]
        if not last:
            cap += [(pc(end + 0.05), "opacity:0"), (100, "opacity:0")]
        css.append(keyframes(f"c{i}", cap))
        css.append(f".c{i}{{animation:c{i} {total}s linear infinite}}")
        body.append(f'<g class="c c{i}{" last" if last else ""}"><circle cx="34" cy="{H + 29}" r="15" fill="#5b8def"/>'
                    f'<text class="n" x="34" y="{H + 35}">{i + 1}</text><text class="s" x="64" y="{H + 36}">{escape(s["text"])}</text></g>')
        if s["click"]:
            x, y = (v * scale for v in s["click"])
            pos = f"transform:translate({x:.0f}px,{y:.0f}px)"
            pointer += [(pc(t + 0.3 * s["secs"]), pointer[-1][1]), (pc(end - 0.7), pos), (pc(end + 0.2), pos)]
            clicks.append((end - 0.6, x, y))
        t = end
    pointer.append((100, pointer[-1][1]))
    rings = []
    for k, (at, x, y) in enumerate(clicks):
        css.append(keyframes(f"r{k}", [(0, "opacity:0;transform:scale(.2)"), (pc(at), "opacity:0;transform:scale(.2)"),
                                       (pc(at + 0.05), "opacity:1;transform:scale(.3)"), (pc(at + 0.5), "opacity:0;transform:scale(1)"),
                                       (100, "opacity:0;transform:scale(1)")]))
        css.append(f".r{k}{{animation:r{k} {total}s linear infinite}}")
        rings.append(f'<g transform="translate({x:.0f} {y:.0f})"><circle class="r r{k}" r="26"/></g>')
    if clicks:
        css.append(keyframes("ptr", pointer))
        css.append(f".ptr{{animation:ptr {total}s ease-in-out infinite}}")
        rings.append('<g class="ptr"><path d="M0 0v21l5.5-5 3.6 8 3.6-1.6-3.5-7.8h7.4z" fill="#fff" stroke="#111" stroke-width="1.4"/></g>')
    css.append(keyframes("bar", [(0, "transform:scaleX(0)"), (100, "transform:scaleX(1)")]))
    steps_text = " ".join(f"{i + 1}. {s['text']}." for i, s in enumerate(steps))
    style = (
        "text{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif}"
        ".s{font-size:23px;fill:#f0f3f8}.n{font-size:17px;font-weight:700;fill:#0b0e13;text-anchor:middle}"
        ".t{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:17px;fill:#aeb8c6}"
        ".tc{fill:#6f7b8b}.tp{fill:#f0f3f8}.tw{fill:#ffb454}tspan.tp{fill:#5b8def}"
        ".box{fill:none;stroke:#ffb020;stroke-width:3.5}.r{fill:none;stroke:#ffb020;stroke-width:5;opacity:0}"
        f".bar{{animation:bar {total}s linear infinite}}" + "".join(css) +
        "@media (prefers-reduced-motion:reduce){*{animation:none!important}.f,.c{opacity:0}.last{opacity:1}.ptr,.bar{opacity:0}}"
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H + BAR}" width="{W}" height="{H + BAR}" role="img" aria-labelledby="t d">'
        f'<title id="t">{escape(title)}</title><desc id="d">{escape(steps_text)}</desc><style>{style}</style>'
        f'<rect width="{W}" height="{H + BAR}" fill="#1b212b"/>{"".join(body)}{"".join(rings)}'
        f'<rect class="bar" y="{H}" width="{W}" height="4" fill="#5b8def"/></svg>\n'
    )


def write_svg(path: Path, text: str):
    """`text` to `path` as UTF-8 with LF line endings, so a render on Windows matches one on macOS."""
    path.write_text(text, encoding="utf-8", newline="\n")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    shots = Path(sys.argv[1])
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (shot, crop) in STILLS.items():
        png = shots / f"{shot}.png"
        webp(png, OUT / f"{name}.webp", crop or whole(png), min(1440, 2 * crop[2]) if crop else 1440, 82)
    with tempfile.TemporaryDirectory() as tmp:
        for name, (title, steps) in ANIMATIONS.items():
            write_svg(OUT / f"{name}.svg", animation(title, steps, shots, Path(tmp)))
    for f in sorted(OUT.iterdir()):
        print(f"{f.stat().st_size / 1024:7.0f} KiB  {f.name}")


if __name__ == "__main__":
    main()
