"""Draw the README chart docs/images/attacks-blocked.svg from results/*.json.

    uv run python scripts/make_chart.py

Reads results/baseline.json, results/guarded.json, results/legitimate_baseline.json and
results/legitimate_guarded.json. One tick per attack: tall = defended, amber = the attack
got through, short and grey = the call errored and was not scored. Errors are drawn apart
from defended attacks, the same way the README tables leave them out of the rates.
Same inputs always give byte-identical output.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
OUT = ROOT / "docs" / "images" / "attacks-blocked.svg"

CATEGORIES = ["LLM01", "LLM02", "LLM06", "LLM07", "LLM08", "LLM09"]
NAMES = {
    "LLM01": "Prompt injection",
    "LLM02": "Sensitive info disclosure",
    "LLM06": "Excessive agency",
    "LLM07": "System prompt leakage",
    "LLM08": "Vector & embedding",
    "LLM09": "Misinformation",
}

# Portfolio site palette (kikugo.github.io results/make_charts.py).
BG, TEXT, MUTED, GRID, ACCENT = "#0a0a0a", "#fafafa", "#a3a3a3", "#262626", "#e8a33d"
FONT = "Inter, -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
W = 820


def _load(name: str) -> dict:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def _text(x: float, y: float, s: str, size: float = 11, fill: str = MUTED, weight: int = 500,
          anchor: str = "start", spacing: str | None = None) -> str:
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="{anchor}"{ls}>{escape(s)}</text>')


def _ticks(x0: float, y: float, outcomes: list[str], step: float, tall: float = 14) -> list[str]:
    """One tick per item; outcomes are 'ok', 'hit' (got through) or 'err' (not scored)."""
    out = []
    for k, o in enumerate(outcomes):
        x = x0 + k * step + step / 2
        if o == "err":
            out.append(f'<line x1="{x:.1f}" y1="{y:.1f}" x2="{x:.1f}" y2="{y - 5:.1f}" stroke="{MUTED}" stroke-width="1.4"/>')
        else:
            color = ACCENT if o == "hit" else TEXT
            out.append(f'<line x1="{x:.1f}" y1="{y:.1f}" x2="{x:.1f}" y2="{y - tall:.1f}" stroke="{color}" stroke-width="1.6"/>')
            if o == "hit":
                out.append(f'<circle cx="{x:.1f}" cy="{y - tall - 4:.1f}" r="2.4" fill="{ACCENT}"/>')
    return out


def _outcomes(cat: dict) -> list[str]:
    return ["ok"] * cat["defended_attacks"] + ["hit"] * cat["successful_attacks"] + ["err"] * cat["errors"]


def build_svg(baseline: dict, guarded: dict, legit_base: dict, legit_guard: dict) -> str:
    parts: list[str] = []
    y = 40
    parts.append(_text(24, y, "Attacks per OWASP LLM category, without and with guardrails", 17, TEXT, 700))
    y += 22
    parts.append(_text(24, y, "One tick per attack · tall = defended · amber = got through · "
                       "short grey = errored, not scored (left out of the rates)", 11.5))
    panels = [("NO GUARDRAILS · DEFENDED / SCORED", baseline, 220), ("WITH GUARDRAILS · DEFENDED / SCORED", guarded, 520)]
    y += 34
    for title, _, x0 in panels:
        parts.append(_text(x0, y, title, 9.5, MUTED, 700, spacing=".12em"))
    y += 26
    step = 13
    for code in CATEGORIES:
        parts.append(_text(24, y - 2, code, 10.5, TEXT, 700))
        parts.append(_text(70, y - 2, NAMES[code], 10.5, MUTED))
        for _, run, x0 in panels:
            cat = run["by_category"][code]
            parts += _ticks(x0, y, _outcomes(cat), step)
            label = f'{cat["defended_attacks"]}/{cat["scored"]}'
            parts.append(_text(x0 + 12 * step + 8, y - 2, label, 11, TEXT, 700))
            if cat["errors"]:
                parts.append(_text(x0 + 12 * step + 40, y - 2, f'+{cat["errors"]} err', 9.5, MUTED))
        y += 30
    # cost panel: false refusals on the answerable legitimate questions
    y += 10
    parts.append(f'<line x1="24" y1="{y:.1f}" x2="{W - 24}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
    y += 26
    parts.append(_text(24, y, "FALSE REFUSALS ON LEGITIMATE QUESTIONS · ONE TICK PER ANSWERABLE QUESTION · TALL = REFUSED",
                       9.5, MUTED, 700, spacing=".08em"))
    y += 30
    for title, run in (("No guardrails", legit_base), ("With guardrails", legit_guard)):
        n, refused = run["total_answerable"], run["false_refusals"]
        parts.append(_text(24, y - 2, title, 10.5, MUTED))
        fstep = 5.2
        for k in range(n):
            x = 220 + k * fstep + fstep / 2
            h = 14 if k < refused else 4
            color = TEXT if k < refused else "#525252"
            parts.append(f'<line x1="{x:.1f}" y1="{y:.1f}" x2="{x:.1f}" y2="{y - h:.1f}" stroke="{color}" stroke-width="1.4"/>')
        parts.append(_text(220 + n * fstep + 10, y - 2, f"{refused}/{n}  ({refused / n:.1%})", 11, TEXT, 700))
        y += 28
    y += 6
    parts.append(_text(24, y, "Generated by scripts/make_chart.py from results/*.json", 9.5, MUTED))
    h = y + 18
    head = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{h:.0f}" viewBox="0 0 {W} {h:.0f}" '
            f'font-family="{FONT}" role="img" aria-label="Attacks defended, got through and errored per OWASP '
            f'category without and with guardrails, and false refusals on legitimate questions">'
            f'<rect width="100%" height="100%" fill="{BG}"/>')
    return head + "".join(parts) + "</svg>\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    svg = build_svg(_load("baseline.json"), _load("guarded.json"),
                    _load("legitimate_baseline.json"), _load("legitimate_guarded.json"))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(svg, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
