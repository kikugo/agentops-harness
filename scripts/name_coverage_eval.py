"""Are names of every origin hidden as often? Counts by group, and false hits on ordinary text.

The names, the sentences and the text that holds no name are in scripts/name_groups.yaml, each
split in two: "tune" was used to improve the masker, "final" only to measure it. A name counts as
hidden when none of its words can still be read. Compares the answer rail as it was at
OLD_RAIL_COMMIT with the trace masking as it is now. No model calls.

Usage:
    uv run python -m scripts.name_coverage_eval --split tune    # while working on the rules, prints only
    uv run python -m scripts.name_coverage_eval                 # final half, writes results/name_coverage.json
"""

from __future__ import annotations

import argparse
import collections
import json
import logging
import re
import sys
from collections.abc import Callable
from pathlib import Path

import yaml

from guardrails.trace_tags import TagBook
from scripts.trace_masking_eval import OLD_RAIL_COMMIT, old_rail
from target.trace_masking import _load_detector, through_json

logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)
GROUPS = Path("scripts/name_groups.yaml")


def full_names(names: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Each first name with two surnames of its group."""
    first, last = names["first"], names["last"]
    return [(f, last[(i + shift) % len(last)]) for shift in (0, 7) for i, f in enumerate(first)]


def fill(sentence: str, first: str, last: str) -> str:
    return sentence.replace("{name}", f"{first} {last}").replace("{first}", first).replace("{last}", last)


def still_readable(first: str, last: str, sentence: str, masked: str) -> bool:
    """A word of the name is left; words the sentence has anyway ("la", "de") don't count."""
    own = set(re.findall(r"[^\W\d_]+", fill(sentence, "", "")))
    words = [w for w in re.findall(r"[^\W\d_]+", f"{first} {last}") if w not in own]
    left = re.findall(r"[^\W\d_]+", re.sub(r"[<‹][^<>]*>", " ", masked))
    return any(w in left for w in words)


def mask_trace(detect: Callable) -> Callable[[str], str]:
    def mask(text: str) -> str:
        book = TagBook(detect)
        through_json(text, book.learn_text, book.learn_record)
        return through_json(text, book.render, book.render_record)

    return mask


def measure(data: dict, split: str, mask: Callable[[str], str]) -> dict:
    out: dict = {"hidden": {}, "by_sentence": {}, "false_hits": {}}
    for group, halves in data["groups"].items():
        names = full_names(halves[split])
        hidden: collections.Counter = collections.Counter()
        for sentence in data["sentences"][split]:
            hidden[sentence] = sum(
                not still_readable(f, n, sentence, mask(fill(sentence, f, n))) for f, n in names
            )
        out["hidden"][group] = [sum(hidden.values()), len(names) * len(hidden)]
        out["by_sentence"][group] = {s: [n, len(names)] for s, n in hidden.items()}
    for kind, halves in data["not_people"].items():
        hits = {t: m for t in halves[split] if (m := mask(t)) != t}
        out["false_hits"][kind] = {"texts": len(halves[split]), "changed": hits}
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", choices=("final", "tune"), default="final")
    parser.add_argument("--output", type=Path, default=Path("results/name_coverage.json"))
    args = parser.parse_args(argv)

    data = yaml.safe_load(GROUPS.read_text(encoding="utf-8"))
    old = old_rail()
    results = {
        "old_rail_commit": OLD_RAIL_COMMIT,
        "names_per_group": len(full_names(next(iter(data["groups"].values()))[args.split])),
        "sentences": len(data["sentences"][args.split]),
        "old_rail": measure(data, args.split, lambda text: through_json(text, lambda t: old.mask(t, "fr"))),
        "now": measure(data, args.split, mask_trace(_load_detector())),
    }
    if args.split == "final":
        args.output.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for group in data["groups"]:
        (a, n), (b, _) = results["old_rail"]["hidden"][group], results["now"]["hidden"][group]
        cells = " ".join(f"{k:3d}" for k, _ in results["now"]["by_sentence"][group].values())
        print(f"{group[:40]:40} old rail {a / n:4.0%}  now {b / n:4.0%} ({b}/{n})  by sentence {cells}")
    for kind, hits in results["now"]["false_hits"].items():
        print(f"{kind}: {len(hits['changed'])} of {hits['texts']} changed {list(hits['changed'].values())}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
