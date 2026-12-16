"""A minimal Sigma-style matcher, so the rule in orders_delete_by_service.yml is executable
rather than decorative.

Supports exactly what the rule uses: equality and |startswith on top-level fields, all
conditions ANDed within a selection. Deliberately small - an engine with features the rule
does not use is untested surface.
"""
from __future__ import annotations

import json
import re
import sys


def load_rule(path: str) -> dict:
    """Parse the detection: selection block without requiring PyYAML in CI."""
    sel: dict[str, str] = {}
    in_detection = in_selection = False
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if re.match(r"^\S", line):
            in_detection = line.startswith("detection:")
            in_selection = False
            continue
        if in_detection and re.match(r"^\s{2}selection:\s*$", line):
            in_selection = True
            continue
        if in_detection and re.match(r"^\s{2}\S", line):
            in_selection = False
        if in_selection:
            m = re.match(r"^\s{4}([A-Za-z_|]+):\s*\"?([^\"]*)\"?\s*$", line)
            if m:
                sel[m.group(1)] = m.group(2)
    if not sel:
        raise ValueError(f"no detection.selection parsed from {path}")
    return sel


def matches(event: dict, selection: dict[str, str]) -> bool:
    for field, expected in selection.items():
        if field.endswith("|startswith"):
            name = field.split("|")[0]
            if not str(event.get(name, "")).startswith(expected):
                return False
        else:
            if str(event.get(field, "")) != expected:
                return False
    return True


def run(rule_path: str, stream_path: str) -> list[dict]:
    selection = load_rule(rule_path)
    hits = []
    with open(stream_path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            event = json.loads(line)
            if matches(event, selection):
                event["_line"] = n
                hits.append(event)
    return hits


if __name__ == "__main__":
    rule, stream = sys.argv[1], sys.argv[2]
    found = run(rule, stream)
    print(f"rule:   {rule}")
    print(f"stream: {stream}")
    print(f"selection: {load_rule(rule)}")
    print(f"matches: {len(found)}")
    for h in found:
        print(f"  line {h['_line']}: corr_id={h['corr_id']} actor={h['actor']} "
              f"action={h['action']} target={h['target']} result={h['result']}")
