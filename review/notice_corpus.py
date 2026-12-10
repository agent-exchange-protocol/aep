# SPDX-License-Identifier: Apache-2.0
"""The conformance corpus for an operator's staging: fixed keys and fixed bodies, signed fresh each
time this is run, with `exp` relative to the moment it runs. A file of notices signed once would go stale within
the standard's longest life, and a corpus of published test keys in production's registry would let anyone
publish as them, which is why the keys below are kept apart from `vectors/keys.json` (which production
never registers) and from any key this package signs vectors with, and why `build()` takes `now` instead of
closing over a fixed time. For staging only: an operator's check registers these Actors there once and keeps
them between runs; nobody registers them in production.

    python review/notice_corpus.py             builds the corpus at the current time, checks each notice against
                                                the Notice definition and against check_shape, and prints a summary.
                                                No network: it signs and validates, it does not send

Two Actors (a Bay Area poster, a Korea poster, San Francisco first) each publish three notices at the places
`vectors/bases.json` holds as `service_check`: San
Francisco, Oakland and San Jose, all `US-CA`; Seoul (`KR-11`), Incheon (`KR-28`) and Busan (`KR-26`), each with its
place in `near`, read from that file and never typed again. Three a base is the cut the daily count of new notices
makes on a live run. Both
directions are among them, so a conformance run tries against a live Index what `notices.json`'s list proves offline.
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ref"))

from aep import schema  # noqa: E402
from aep.crypto import SigningKey  # noqa: E402
from aep.ids import actor_id  # noqa: E402
from aep.record import check_shape, new_record, sign_record  # noqa: E402

NOTICE_CT = "application/aep.notice+json"
# Fixed seeds, distinct from vectors/keys.json's: a conformance Actor is registered on staging, never in
# production, so it must never be mistaken for a vector's.
_POSTER_SEEDS = {
    "bay_area_poster": bytes([0xC0] * 32),
    "korea_poster": bytes([0xC1] * 32),
}
# Fixed bodies: the content does not change run to run, only the signature and exp do. Each names its place in
# bases.json, which gives its point and its code.
_BODIES = {
    "bay_area_poster": [
        dict(place="San Francisco", direction="offer", title="Used folding bicycle", tags=["bicycle", "used", "folding"],
             amount={"amount": "44999", "currency": "USD"}),
        dict(place="Oakland", direction="want", title="Barista wanted, part time", tags=["job", "barista", "parttime"]),
        dict(place="San Jose", direction="offer", title="Go meetup, Dec 12", tags=["event", "go"], days=7),
    ],
    "korea_poster": [
        dict(place="Seoul", direction="offer", title="중고자전거 팝니다", tags=["bicycle", "used", "자전거"],
             amount={"amount": "480000", "currency": "KRW"}),
        dict(place="Incheon", direction="want", title="바리스타 구함, 파트타임", tags=["job", "barista", "parttime"]),
        dict(place="Busan", direction="offer", title="부산 자전거 모임, 12월 12일", tags=["event", "bicycle", "자전거"], days=7),
    ],
}
_BASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors", "bases.json")


def _places() -> dict:
    """Each place of both bases by name, as bases.json holds it (point and code)."""
    with open(_BASES, encoding="utf-8") as f:
        bases = json.load(f)
    return {p["name"]: p for base in bases["bases"].values() for p in base["places"]}


def build(now: int) -> dict:
    """`{poster_name: (actor_id, [signed notice, ...])}`, signed as of `now` with `exp` relative to it."""
    out, places = {}, _places()
    for name, seed in _POSTER_SEEDS.items():
        key = SigningKey.from_seed(seed)
        issuer = actor_id(key.pub)
        notices = []
        for i, body in enumerate(_BODIES[name]):
            data: dict = {"direction": body["direction"]}
            if "amount" in body:
                data["amount"] = body["amount"]
            place = places[body["place"]]
            rec = new_record(issuer, "payload", {"content_type": NOTICE_CT, "data": data},
                             ttl=body.get("days", 14) * 86400, summary=body["title"],
                             ext={"index.v1": {"tags": body["tags"], "region": [place["region"]], "near": [place["point"]]}},
                             rid=f"01JC7X{name[:4].replace('_', '').upper()}0000000000N{i:02d}", iat=now)
            sign_record(rec, issuer, "sig-1", key, signed_at=now)
            notices.append(rec)
        out[name] = (issuer, notices)
    return out


def main() -> int:
    import time
    now = int(time.time())
    corpus = build(now)
    notice_def = schema.defs()["Notice"]
    fails = 0
    for name, (issuer, notices) in corpus.items():
        for rec in notices:
            problem = schema.problem(rec, notice_def)
            try:
                check_shape(rec)
                shape_ok = True
            except Exception as e:   # noqa: BLE001 - any exception here is a failure to report, not to hide
                shape_ok = False
                print(f"FAIL {name} {rec['id']}: check_shape raised {type(e).__name__}: {e}")
            ok = problem is None and shape_ok
            print(("ok  " if ok else "FAIL") + f" {name} ({issuer}) {rec['id']}: {rec['summary']!r}" + (f"  ({problem})" if problem else ""))
            fails += 0 if ok else 1
    print(f"\n{sum(len(n) for _, n in corpus.values())} notices built, {fails} failure(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
