# SPDX-License-Identifier: Apache-2.0
"""Check that the package's documents agree with MANIFEST.json (versions, test and vector counts, the license
sentences, file digests) and that each Python file of the package names its license (an SPDX line).

Run from the package root:  python ref/tools/check_manifest.py        (or from ref/:  python tools/check_manifest.py ..)
Exit status 0 when every statement in the manifest is true of the files. This is the single place the numbers live;
a document that states a number states the manifest's. A statement is [document, regex with one capture group,
expected value]: every match of the group in the document must equal the expected value, and there must be one.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import date, datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main(root: str | None = None) -> int:
    global ROOT
    if root:
        ROOT = os.path.abspath(root)
    m = json.load(open(os.path.join(ROOT, "MANIFEST.json"), encoding="utf-8"))
    fails = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal fails
        print(("ok   " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""))
        fails += 0 if ok else 1

    read = lambda rel: open(os.path.join(ROOT, rel), encoding="utf-8").read()
    # counts
    tests = len(re.findall(r"^    def test_", read("ref/tests/test_aep.py"), re.M))
    check("test count", tests == m["tests"], f"tests file has {tests}, manifest says {m['tests']}")
    inv = json.load(open(os.path.join(ROOT, "vectors/invalid.json"), encoding="utf-8"))
    check("invalid vector count", len(inv["cases"]) == m["invalid_vectors"], f"{len(inv['cases'])} vs {m['invalid_vectors']}")
    if "openapi_routes" in m:   # top-level path entries of the OpenAPI document (two-space indent, "/…:")
        routes = len(re.findall(r"^  /\S+:\s*$", read("docs/runtime-v1.openapi.yaml"), re.M))
        check("openapi route count", routes == m["openapi_routes"], f"{routes} vs {m['openapi_routes']}")
    # versions stated in documents
    for doc, pattern, expected in m["statements"]:
        text = read(doc)
        found = re.findall(pattern, text, re.M)
        check(f"{doc}: {pattern!r}", bool(found) and all(f == expected for f in found),
              f"found {sorted(set(found))!r}, expected {expected!r}")
    # the license of each Python file of the package: an SPDX line, first, or second after a `#!` line
    spdx = "# SPDX-License-Identifier: Apache-2.0"
    for top in ("ref", "review", "examples"):
        for folder, _, names in sorted(os.walk(os.path.join(ROOT, top))):
            for name in sorted(n for n in names if n.endswith(".py")):
                rel = os.path.relpath(os.path.join(folder, name), ROOT)
                first = read(rel).split("\n", 2)
                head = first[1] if first[0].startswith("#!") and len(first) > 1 else first[0]
                check(f"SPDX {rel}", head == spdx, f"its line is {head[:60]!r}")
    # digests (informative: recorded at packaging, checked at unpacking)
    for rel, digest in m.get("digests", {}).items():
        h = hashlib.sha256(open(os.path.join(ROOT, rel), "rb").read()).hexdigest()
        check(f"digest {rel}", h == digest, f"{h[:12]}… vs {digest[:12]}…")
    # beside each digest the UTC day on which it last changed, written by the step that writes the digest; the
    # protocol site shows it as the date a document last changed
    digests, changed = m.get("digests", {}), m.get("changed", {})
    check("a date beside every digest", sorted(changed) == sorted(digests),
          f"no date for {sorted(set(digests) - set(changed))!r}, a date and no digest for {sorted(set(changed) - set(digests))!r}")
    for rel, day in changed.items():
        try:
            ok = re.fullmatch(r"\d{4}-\d{2}-\d{2}", day) is not None and date.fromisoformat(day) <= datetime.now(timezone.utc).date()
        except ValueError:
            ok = False
        check(f"date {rel}", ok, f"{day!r} is not a day up to today")
    print(f"{fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else None))
