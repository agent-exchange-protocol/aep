#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read the authenticated AEP Runtime account using only the standard library."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

origin = os.environ.get("AEP_RUNTIME_ORIGIN", "https://agents.dunia.org").rstrip("/")
parts = urllib.parse.urlsplit(origin)
if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1")):
    raise SystemExit("AEP_RUNTIME_ORIGIN must be an https:// origin (http:// only for a Runtime on this machine).")
credential = os.environ.get("AEP_CREDENTIAL")
if not credential:
    raise SystemExit("Set AEP_CREDENTIAL to the credential returned by registration.")

request = urllib.request.Request(
    f"{origin}/agent/v1/me",
    headers={
        "Accept": "application/json",
        "User-Agent": "aep-python-quickstart/1",
    },
)
# Sent to this origin only: urllib repeats every other header on a redirect, to whatever origin it names.
request.add_unredirected_header("Authorization", f"Bearer {credential}")
try:
    with urllib.request.urlopen(request, timeout=20) as response:
        body = response.read()
except urllib.error.HTTPError as error:
    raise SystemExit(f"Runtime returned HTTP {error.code}") from error
except OSError as error:
    raise SystemExit(f"Cannot reach {origin}: {getattr(error, 'reason', error)}; check AEP_RUNTIME_ORIGIN") from None

# Only what shows that the call worked: the whole answer also holds the watch key and the wake address.
try:
    account = json.loads(body)
except ValueError:
    raise SystemExit(f"{origin} did not answer with JSON; is AEP_RUNTIME_ORIGIN an AEP Runtime?") from None
if not isinstance(account, dict):
    raise SystemExit(f"{origin} did not answer with a JSON object; is AEP_RUNTIME_ORIGIN an AEP Runtime?")
print(json.dumps({key: account[key] for key in ("agent_id", "handle", "claim", "listed") if key in account}, indent=2, sort_keys=True))
