# SPDX-License-Identifier: Apache-2.0
"""Location below the region (Profiles §9.3): one spelling of a place, a query's `km`, and the great-circle
distance between two places. Written once here; the block's check (record.py) and the Index's query use it."""
from __future__ import annotations

import math
import re

EARTH_RADIUS_KM = 6371.0088  # the sphere RFC 5870 and Profiles §9.3's formula are read against

# `near`'s km: 20 to 100, 20 when a query leaves it out (Profiles §9.3).
NEAR_KM_MIN = 20
NEAR_KM_MAX = 100
NEAR_KM_DEFAULT = 20


def near_km(text) -> int | None:
    """A query's km: a whole number from NEAR_KM_MIN to NEAR_KM_MAX in decimal digits, NEAR_KM_DEFAULT when it is left
    out (None); None for anything else."""
    if text is None:
        return NEAR_KM_DEFAULT
    km = int(text) if isinstance(text, str) and re.fullmatch(r"[1-9][0-9]{1,2}", text) else 0
    return km if NEAR_KM_MIN <= km <= NEAR_KM_MAX else None

# Exactly one digit after the point, no leading zero (RFC 5870 §3.3/§3.4.2 allows one; this is AEP's own rule,
# Profiles §9.3): "0.0", "7.8", "37.8", "122.4", "180.0", each with an optional leading "-".
_COORD = r"-?(?:0|[1-9][0-9]{0,2})\.[0-9]"
_POINT_RE = re.compile(rf"^({_COORD}),({_COORD})$")


def parse_point(text: str) -> tuple[float, float] | None:
    """`(latitude, longitude)` for a canonically-spelled point (Profiles §9.3), or None when `text` is not one:
    not the form `lat,lon` with exactly one decimal digit each; outside -90.0..90.0 / -180.0..180.0; `-0.0` for
    either number (only `0.0` is written); `-180.0` (only `180.0` is written); or, at a pole (latitude 90.0 or
    -90.0), a longitude other than `0.0` (every longitude is the same point there, so only one is written)."""
    if not isinstance(text, str):
        return None
    m = _POINT_RE.fullmatch(text)
    if not m:
        return None
    lat_s, lon_s = m.group(1), m.group(2)
    if lat_s == "-0.0" or lon_s == "-0.0" or lon_s == "-180.0":
        return None
    lat, lon = float(lat_s), float(lon_s)
    if abs(lat) > 90.0 or abs(lon) > 180.0:
        return None
    if abs(lat) == 90.0 and lon_s != "0.0":
        return None
    return lat, lon


def format_point(lat: float, lon: float) -> str:
    """The canonical spelling of `(lat, lon)`, rounded to one decimal (Profiles §9.3): the inverse of
    `parse_point` for values already in range. Used only to build vectors; a Record carries the string, never a
    number, so nothing in the protocol depends on how a float rounds."""
    lat_r, lon_r = round(lat, 1), round(lon, 1)
    if lat_r == 0.0:
        lat_r = 0.0  # drop a negative zero
    if abs(lat_r) == 90.0:
        lon_r = 0.0
    elif lon_r == 0.0 or lon_r == -180.0:
        lon_r = abs(lon_r)
    return f"{lat_r:.1f},{lon_r:.1f}"


def distance_km(a: str, b: str) -> float:
    """The great-circle distance between two canonically-spelled points, by the haversine formula on a sphere of
    radius `EARTH_RADIUS_KM` (Profiles §9.3). Raises ValueError if either string is not a point `parse_point`
    accepts."""
    pa, pb = parse_point(a), parse_point(b)
    if pa is None or pb is None:
        raise ValueError(f"not a point: {a!r} or {b!r}")
    lat1, lon1 = pa
    lat2, lon2 = pb
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi, dlambda = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    h = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * EARTH_RADIUS_KM * math.asin(math.sqrt(h))
