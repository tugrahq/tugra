#!/usr/bin/env python3
"""Fails when a ZAP report has an alert of medium risk or higher that .zap/rules.tsv does not accept.

    zap_check.py <rules.tsv> <report.json>...

ZAP's own exit code cannot say "fail from medium risk up": a rule that is not in
the file is only a warning. Here a rule set to IGNORE or WARN in the file is
accepted (it has a reason in its third column), and any other alert of risk
medium (2) or high (3) fails. Low and informational alerts are listed only.
"""

import csv
import json
import sys

MEDIUM = 2


def accepted(rules_path):
    ids = {}
    with open(rules_path, newline="") as f:  # NOSONAR: a tool for the command line and CI, the paths are the caller's own
        for row in csv.reader(f, delimiter="\t"):
            if not row or row[0].startswith("#"):
                continue
            if len(row) < 3 or not row[2].strip():
                sys.exit(f"{rules_path}: rule {row[0]} has no reason in the third column")
            if row[1] in ("IGNORE", "WARN"):
                ids[row[0]] = row[1]
    return ids


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    ids = accepted(argv[1])
    failed = False
    for path in argv[2:]:
        with open(path) as f:  # NOSONAR: same as above
            report = json.load(f)
        alerts = [a for site in report.get("site", []) for a in site.get("alerts", [])]
        print(f"{path}: {len(alerts)} alert(s)")
        for a in alerts:
            risk = int(a.get("riskcode", 0))
            rule = a.get("pluginid", "?")
            fail = risk >= MEDIUM and rule not in ids
            failed = failed or fail
            mark = "FAIL" if fail else ("accepted" if rule in ids else "note")
            print(f"  {mark}: [{rule}] {a.get('name')} ({a.get('riskdesc')}), {a.get('count', '?')} instance(s)")
            if fail:
                for i in a.get("instances", [])[:3]:
                    print(f"      {i.get('method')} {i.get('uri')}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
