# SPDX-License-Identifier: Apache-2.0
"""Generate `registry/regions.json` from the vendored CLDR release 49 files (Profiles §9.3): the codes of
this specification version, with no entry and no exclusion added by hand.

Run from ref/:  python tools/gen_regions.py ../registry

The rule (checked against the data, not assumed):

1. A country is a code whose `idStatus` is `regular` in `validity/region.xml` AND that carries a `numeric`
   attribute in `supplemental/supplementalData.xml`'s `territoryCodes` (the second clause excludes the seven
   CLDR-reserved-only codes that are `regular` but have no numeric assignment: AC, CP, CQ, DG, EA, IC, TA).
   249 ISO countries plus Kosovo's XK (CLDR's only other `regular` + numeric code) = 250.
2. A subdivision is a code whose `idStatus` is `regular` in `validity/subdivision.xml`, written `XX-YYY`
   (`supplemental/subdivisions.xml`'s lower-case concatenated form, split after the first two letters and
   upper-cased: `kr41` -> `KR-41`, `fr75c` -> `FR-75C`).
3. Every code's `parent` is the group it is a child of in `supplemental/subdivisions.xml`'s containment
   (a country for a first-level subdivision, another subdivision for the 29 countries with two levels); a country
   itself has no parent.
4. A `deprecated` subdivision with exactly one `subdivisionAlias` target in `supplemental/supplementalMetadata.xml`
   that is itself one of this file's codes gets a `replacements` entry naming it (`FI-01` -> `AX`): the regions
   file names the code to write instead where CLDR names one that the file holds. A deprecated
   code with no alias, with several targets (e.g. a later split), or whose one target this rule excludes (`FR-CP`
   and `SH-TA`, aliased to `CP` and `TA`, which item 1's clause excludes) is simply not a code of the file, with no
   replacement named: the same as a code CLDR never had.

Containment stays two levels and the world (Profiles §9.3): a search follows a subdivision's first two characters,
not this file's `parent`. `parent` is written so that a later version that does follow it needs no new data; nothing
reads it for that today.
"""
from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET

SOURCE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cldr-source")
CLDR_RELEASE = "49"


def _expand(text: str) -> list[str]:
    """CLDR's validity lists write a run of codes as a range on the last character ("ad02~8" is ad02..ad08)."""
    out = []
    for token in text.split():
        m = re.match(r"^(.*?)([0-9A-Za-z])~([0-9A-Za-z])$", token)
        if m:
            head, a, b = m.groups()
            out += [head + chr(c) for c in range(ord(a), ord(b) + 1)]
        else:
            out.append(token)
    return out


def _parse(name: str) -> ET.Element:
    return ET.parse(os.path.join(SOURCE_DIR, name)).getroot()


def _region_status() -> dict[str, str]:
    root = _parse("validity-region.xml")
    status = {}
    for node in root.iter("id"):
        if node.get("type") == "region":
            for code in _expand(node.text or ""):
                status[code] = node.get("idStatus")
    return status


def _territory_numeric() -> set[str]:
    root = _parse("supplemental-data.xml")
    return {node.get("type") for node in root.iter("territoryCodes") if node.get("numeric")}


def _subdivision_status() -> dict[str, str]:
    root = _parse("validity-subdivision.xml")
    status = {}
    for node in root.iter("id"):
        if node.get("type") == "subdivision":
            for code in _expand(node.text or ""):
                status[code] = node.get("idStatus")
    return status


def _child_to_parent_group() -> dict[str, str]:
    """CLDR's lower-case concatenated form throughout: `kr41` -> `KR` (first level) or, for the 29 two-level
    countries, a subdivision such as `fr75c` -> `fridf`."""
    root = _parse("supplemental-subdivisions.xml")
    out: dict[str, str] = {}
    for node in root.iter("subgroup"):
        parent = node.get("type") or ""
        for child in (node.get("contains") or "").split():
            out[child] = parent
    return out


def _subdivision_aliases() -> dict[str, list[str]]:
    root = _parse("supplemental-metadata.xml")
    return {node.get("type"): (node.get("replacement") or "").split() for node in root.iter("subdivisionAlias")}


def _code_of(lower: str) -> str:
    """`kr41` -> `KR-41`; a bare two-letter country such as `kr` (never produced by CLDR's lists, but the function
    is total) -> `KR`."""
    return lower.upper() if len(lower) <= 2 else f"{lower[:2].upper()}-{lower[2:].upper()}"


def build() -> dict:
    region_status, subdivision_status = _region_status(), _subdivision_status()
    numeric = _territory_numeric()
    countries = sorted(code for code, status in region_status.items() if status == "regular" and code in numeric)

    child_to_parent = _child_to_parent_group()
    codes: dict[str, dict] = {country: {"parent": None} for country in countries}
    regular_subdivisions = {lower for lower, status in subdivision_status.items() if status == "regular"}
    for lower in sorted(regular_subdivisions):
        written = _code_of(lower)
        parent_group = child_to_parent.get(lower)
        codes[written] = {"parent": _code_of(parent_group) if parent_group else written[:2]}

    replacements: dict[str, str] = {}
    for lower, targets in _subdivision_aliases().items():
        if subdivision_status.get(lower) != "deprecated" or len(targets) != 1:
            continue  # several targets (a later split): no one code to write instead (item 4 above)
        written, target_written = _code_of(lower), _code_of(targets[0])
        if target_written in codes:
            replacements[written] = target_written
        # else: the one target is itself not a code of this file (FR-CP -> CP, SH-TA -> TA): no replacement named

    return {
        "note": "The regions file of this specification version (Profiles 9.3): every code "
                "an Index MUST accept in a Record's ext[\"index.v1\"].region and in a query's region, generated "
                f"from Unicode CLDR release {CLDR_RELEASE}'s data with no entry and no exclusion added by hand "
                "(tools/gen_regions.py). `parent` is carried for a later version and is not read for containment "
                "(a search follows a subdivision's own first two characters). `replacements` names "
                "the code to write instead for a code CLDR withdrew in favor of exactly one other code of this "
                "file; a withdrawn code with no such entry has none named, the same as a code never issued.",
        "cldr_release": CLDR_RELEASE,
        "codes": codes,
        "replacements": dict(sorted(replacements.items())),
    }


def main(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "regions.json"), "w", encoding="utf-8") as f:
        json.dump(build(), f, indent=1, ensure_ascii=False, sort_keys=False)
        f.write("\n")
    print("wrote", os.path.join(out_dir, "regions.json"))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "..", "registry"))
