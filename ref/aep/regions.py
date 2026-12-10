# SPDX-License-Identifier: Apache-2.0
"""The regions file (Profiles §9.3): the codes an Index MUST check `region` against, generated
from CLDR by tools/gen_regions.py with no entry and no exclusion added by hand. The Gateway's Index calls it for
every Record it files and for a query's region (gateway.py _check_regions)."""
from __future__ import annotations

import json
import os

_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "registry", "regions.json")
with open(_PATH, encoding="utf-8") as _f:
    _DATA = json.load(_f)
CODES: dict = _DATA["codes"]
REPLACEMENTS: dict = _DATA["replacements"]


def is_valid_region(code: str) -> bool:
    """Whether `code` is a code of this specification version's regions file."""
    return code in CODES


def region_parent(code: str) -> str | None:
    """`code`'s parent (a country for a first-level subdivision, another subdivision for the 29 two-level
    countries), or None for a country or a code not of the file. Not read for containment, which knows two levels and
    the world (Profiles §9.3): a search follows a subdivision's own first two characters, never this chain."""
    entry = CODES.get(code)
    return entry["parent"] if entry else None


def region_replacement(code: str) -> str | None:
    """The code to write instead of a withdrawn `code`, when the file names exactly one and that one is itself a
    code of the file, else None (the same as a code CLDR never issued)."""
    return REPLACEMENTS.get(code)


def country_codes(country: str) -> list:
    """Every code of the file at or under `country`, in code order: for a refusal that names a fixed number of a
    country's valid codes."""
    return sorted(code for code in CODES if code == country or code.startswith(f"{country}-"))
