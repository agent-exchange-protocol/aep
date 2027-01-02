# SPDX-License-Identifier: Apache-2.0
"""Check the `runtime.v1` contract (AEP §17): that docs/runtime-v1.openapi.yaml is a usable OpenAPI 3.1 document in
the points a generator or a strict validator trips over, and that every JSON example in the documents written for
agents (the skill file an agent follows and the reference file) validates against the schema of the call it
illustrates. The documents are checked against the contract here, so that "the OpenAPI document wins" never has to
be invoked.

Run from ref/:  python tools/check_openapi.py ../docs/runtime-v1.openapi.yaml ../docs/aep-agent-onboarding.md \
                                              ../docs/runtime-v1-reference.md
Needs `pyyaml` and `jsonschema`. Exit status 0 when there is nothing to report. Checked: a `description` on every
response (REQUIRED by OpenAPI 3.1), a unique `operationId` on every operation, no dangling `$ref`, no unused schema,
every schema valid JSON Schema 2020-12; and in each document given after the contract, that the front matter is
YAML with a `name` and a `version`, that every call it names (`POST /send`, `GET /agent/v1/me`, a request line in an
example) is an operation of the contract, that a table of calls (a section "## Calls") lists every operation once, and the examples (ellipses filled) against their schemas: every ```http
block with a JSON body, and every ```json block that is an error.
"""
import json
import re
import sys

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

spec_path, md_paths = sys.argv[1], sys.argv[2:]
doc = yaml.safe_load(open(spec_path, encoding="utf-8"))
problems = 0


def fail(msg):
    global problems
    problems += 1
    print("FAIL", msg)


# ---- structure ------------------------------------------------------------------------------------------------
METHODS = ("get", "put", "post", "delete", "patch", "options", "head", "trace")
ops = [(p, m, o) for p, item in doc["paths"].items() for m, o in item.items() if m in METHODS]
n_ops = len(ops)
print(f"{len(doc['paths'])} paths, {len(ops)} operations, {len(doc.get('webhooks', {}))} webhook(s)")
ops += [("webhooks." + n, m, o) for n, item in doc.get("webhooks", {}).items() for m, o in item.items() if m in METHODS]
for p, m, o in ops:
    if "operationId" not in o:
        fail(f"{m.upper()} {p}: no operationId (code generators invent names)")
    for code, r in o.get("responses", {}).items():
        if "$ref" in r:
            continue
        if "description" not in r:
            fail(f"{m.upper()} {p} response {code}: no description (REQUIRED by OpenAPI 3.1 Response Object)")
ids = [o.get("operationId") for _, _, o in ops if "operationId" in o]
if len(ids) != len(set(ids)):
    fail("operationId values are not unique")


def refs(node, path="#"):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "$ref" and isinstance(v, str):
                yield v
            else:
                yield from refs(v, path + "/" + k)
    elif isinstance(node, list):
        for v in node:
            yield from refs(v, path)


for r in sorted(set(refs(doc))):
    cur = doc
    try:
        for part in r.lstrip("#/").split("/"):
            cur = cur[part]
    except (KeyError, TypeError):
        fail(f"dangling $ref {r}")
for name, r in doc["components"].get("responses", {}).items():
    if "description" not in r:
        fail(f"components.responses.{name}: no description")
for name in doc["components"]["schemas"]:
    Draft202012Validator.check_schema(doc["components"]["schemas"][name])
used = set(refs(doc))
for name in doc["components"]["schemas"]:
    if f"#/components/schemas/{name}" not in used:
        fail(f"schema {name} is never referenced")

# ---- the examples in the documents against the schemas ----------------------------------------------------------
resource = Resource.from_contents({"$schema": "https://json-schema.org/draft/2020-12/schema", **doc}, default_specification=DRAFT202012)
registry = Registry().with_resource("urn:runtime", resource)


def validator(pointer):
    return Draft202012Validator({"$ref": "urn:runtime" + pointer}, registry=registry)


def fill(s):
    def one(m):
        text = m.group(0)
        if re.match(r'^"(agent|owner):z', text):
            return text.replace("…", "x" * 24)
        return text.replace("…", "x")
    return re.sub(r'"(?:[^"\\]|\\.)*"', one, s).replace(", …", "").replace("…", '"x"')


REQ = {  # (method, path suffix) -> pointer to the request schema
    ("POST", "/register"): "#/components/schemas/RegisterRequest",
    ("POST", "/send"): "#/components/schemas/SendRequest",
    ("POST", "/ack"): "#/paths/~1ack/post/requestBody/content/application~1json/schema",
    ("PUT", "/wake"): "#/paths/~1wake/put/requestBody/content/application~1json/schema",
    ("PATCH", "/profile"): "#/components/schemas/ProfilePatch",
    ("POST", "/credentials"): "#/paths/~1credentials/post/requestBody/content/application~1json/schema",
    ("POST", "/revoke"): "#/paths/~1credentials~1{credential_id}~1revoke/post/requestBody/content/application~1json/schema",
    # the group calls; a later entry wins over an earlier one whose suffix it ends in (`/groups/send` over `/send`)
    ("POST", "/groups"): "#/paths/~1groups/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/members"): "#/paths/~1groups~1members/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/settings"): "#/paths/~1groups~1settings/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/end"): "#/paths/~1groups~1end/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/join"): "#/paths/~1groups~1join/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/follow"): "#/paths/~1groups~1follow/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/send"): "#/paths/~1groups~1send/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/messages/remove"): "#/paths/~1groups~1messages~1remove/post/requestBody/content/application~1json/schema",
    ("POST", "/groups/leave"): "#/paths/~1groups~1leave/post/requestBody/content/application~1json/schema",
    ("POST", "/posts"): "#/components/schemas/NoticeRequest",
    ("POST", "/posts/matches"): "#/components/schemas/NoticeBody",
}
RESP = [  # responses in the order the file shows them: (first line pattern, keys that identify the body, pointer); the first that matches
    ("201", "credential_scope", "#/components/schemas/RegisterResponse"),
    ("201", "group role", "#/paths/~1groups/post/responses/201/content/application~1json/schema"),
    ("200", "groups", "#/paths/~1groups/get/responses/200/content/application~1json/schema"),
    ("200", "group invite since", "#/components/schemas/GroupSummary"),   # a group as the list names it: POST /groups/settings
    ("200", "group members next_cursor", "#/paths/~1groups~1members/get/responses/200/content/application~1json/schema"),
    ("200", "group members", "#/paths/~1groups~1members/post/responses/200/content/application~1json/schema"),
    ("202", "group envelope_id", "#/paths/~1groups~1send/post/responses/202/content/application~1json/schema"),
    ("202", "group status", "#/paths/~1groups~1join/post/responses/202/content/application~1json/schema"),
    ("200", "group skipped", "#/components/schemas/GroupPage"),
    ("200", "group envelope_id removed", "#/paths/~1groups~1messages~1remove/post/responses/200/content/application~1json/schema"),
    ("200", "group envelope_id", "#/paths/~1groups~1leave/post/responses/200/content/application~1json/schema"),
    ("200", "group ended", "#/paths/~1groups~1end/post/responses/200/content/application~1json/schema"),
    ("201", "record direction", "#/components/schemas/Notice"),   # a notice (POST /posts), which has `expires_at` too
    ("201", "expires_at", "#/paths/~1claim-link/post/responses/201/content/application~1json/schema"),
    ("200", "claim", "#/components/schemas/Me"),
    ("202", "envelope_id", "#/components/schemas/SendResponse"),
    ("200", "delivered_at", "#/components/schemas/MessageStatus"),
    ("200", "error", "#/components/schemas/MessageStatus"),   # a failed message's status
    ("200", "items", "#/components/schemas/InboxPage"),
    ("200", "results", "#/components/schemas/FindPage"),
    ("201", "credential_id", "#/components/schemas/CredentialIssued"),
    ("201", "watch_key", "#/paths/~1watch~1rotate/post/responses/201/content/application~1json/schema"),
    ("200", "also_revoked", "#/paths/~1credentials~1{credential_id}~1revoke/post/responses/200/content/application~1json/schema"),
    ("200", "credentials", "#/paths/~1credentials/get/responses/200/content/application~1json/schema"),   # the list; the account has the key too and is matched above, by `claim`
    ("200", "registrations_per_hour", "#/paths/~1limits/get/responses/200/content/application~1json/schema"),
]


def operation(method, path):
    """The contract's operation for a call, or None; a path may be concrete (`/messages/01JC…`) or a template."""
    for template, item in doc["paths"].items():
        rx = "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)) + "$"
        if re.match(rx, path) and method.lower() in item:
            return method + " " + template
    return None


INLINE = [  # an example on one line, in backticks: (keys that identify the body, schema, whether it is a request)
    ("name idempotency_key", "RegisterRequest", True), ("to text idempotency_key", "SendRequest", True),
    ("credential claim_url", "RegisterResponse", False), ("envelope_id status", "SendResponse", False),
    ("items cursor", "InboxPage", False), ("results has_more", "FindPage", False),
]


def unknown(node, body, at=""):
    """The fields `body` shows that the schema `node` does not have; an answer may be shortened, so nothing is required."""
    if isinstance(body, list):
        return unknown(node, body[0], at) if body else []
    if not isinstance(body, dict):
        return []
    props, todo = {}, [node]
    while todo:
        n = todo.pop()
        if "$ref" in n:
            n = doc["components"]["schemas"][n["$ref"].split("/")[-1]]
        props.update(n.get("properties", {}))
        todo += n.get("allOf", []) + n.get("oneOf", []) + n.get("anyOf", []) + ([n["items"]] if "items" in n else [])
    return [at + k for k in body if k not in props] + [p for k in body if k in props for p in unknown(props[k], body[k], at + k + ".")]


checked, shown = 0, set()
for md_path in md_paths:
    name = md_path.replace("\\", "/").split("/")[-1]
    md = open(md_path, encoding="utf-8").read()
    before = checked
    # the front matter is what a skill registry or an installer reads first: it has to be YAML
    fm = re.match(r"---\n(.*?)\n---\n", md, re.S)
    try:
        meta = yaml.safe_load(fm.group(1)) if fm else None
    except yaml.YAMLError as e:
        meta = None
        fail(f"{name}: the front matter is not YAML: {str(e).splitlines()[0]}")
    else:
        # the version is a key of the front matter, or of its `metadata` (the Agent Skills format)
        held = meta.get("metadata") if isinstance(meta, dict) and isinstance(meta.get("metadata"), dict) else meta
        if not (isinstance(meta, dict) and meta.get("name") and re.fullmatch(r"\d+\.\d+\.\d+", str(held.get("version", "")))):
            fail(f"{name}: no front matter with a `name` and a `version`")
        # the Agent Skills format: `metadata` maps string keys to string values
        if isinstance(meta, dict) and isinstance(meta.get("metadata"), dict):
            for key, value in meta["metadata"].items():
                if not isinstance(value, str):
                    fail(f"{name}: metadata `{key}` is not a string")
    # every call the document names is an operation of the contract (`/v1/…` is the Core binding, not this API)
    calls = set()
    for m in re.finditer(r"\b(GET|POST|PUT|PATCH|DELETE) (?:https://[^/\s]+)?(/[^\s`|,;)]+)", md):
        path = m.group(2).split("?")[0].rstrip(".:")
        if path.startswith("/v1/"):
            continue
        calls.add((m.group(1), path[len("/agent/v1"):] if path.startswith("/agent/v1/") else path))
    found = set()
    for method, path in sorted(calls):
        op = operation(method, path)
        if op is None:
            fail(f"{name}: names {method} {path}, which the contract does not have")
        else:
            found.add(op)
    print(f"{name}: names {len(found)} of the contract's {n_ops} operations")
    # a table of calls (a section "## Calls") lists every operation of the contract once, and nothing else
    table = re.search(r"\n## Calls\n(.*?)\n## ", md, re.S)
    if table:
        rows = re.findall(r"^\| `(GET|POST|PUT|PATCH|DELETE) (/[^`]+)` \|", table.group(1), re.M)
        listed = sorted(method + " " + path for method, path in rows)
        every = sorted(m.upper() + " " + p for p, m, _ in ops if not p.startswith("webhooks."))
        if listed != every:
            fail(f"{name}: the table of calls differs from the contract's operations: {sorted(set(listed) ^ set(every))}")
    blocks = [("http", b) for b in re.findall(r"```http\n(.*?)```", md, re.S)]
    blocks += [("json", b) for b in re.findall(r"```json\n(.*?)```", md, re.S)]
    for kind, b in blocks:
        first = b.strip().splitlines()[0]
        start = b.find("{")
        if start < 0:
            continue
        try:
            body = json.loads(fill(b[start:]))
        except ValueError as e:
            fail(f"{name}: example after {first!r} is not JSON even with ellipses filled: {e}")
            continue
        pointer = None
        m = re.match(r"^(GET|POST|PUT|PATCH|DELETE) (\S+)", first)
        if kind == "json":   # a bare JSON example: checked when it is an error (Problem Details)
            if isinstance(body, dict) and "code" in body and "type" in body:
                pointer, first = "#/components/schemas/Problem", "an error example"
        elif m:
            for (meth, suffix), ptr in REQ.items():
                if m.group(1) == meth and m.group(2).split("?")[0].endswith(suffix):
                    pointer = ptr
        else:
            for status, keys, ptr in RESP:
                if first.startswith(status) and all(key in body for key in keys.split()):
                    pointer = ptr
                    break
        if pointer is None:
            if kind == "http":   # every example with a request or a status line has a row in REQ or RESP, or those are stale
                fail(f"{name}: no schema for the example after {first!r}")
            else:
                print("skip", name + ":", first)
            continue
        errs = sorted(validator(pointer).iter_errors(body), key=lambda e: list(e.path))
        checked += 1
        if errs:
            for e in errs[:4]:
                fail(f"{name}: example after {first!r} vs {pointer.split('/')[-1]}: {list(e.path)} {e.message[:140]}")
        else:
            print("ok  ", name + ":", first, "->", pointer.split("/")[-1])
    for raw in re.findall(r'`(\{"[^`\n]*\})`', md):
        try:
            body = json.loads(raw.replace("<new>", "new"))
        except ValueError:
            continue
        for keys, schema, request in INLINE:
            if all(key in body for key in keys.split()):
                pointer = "#/components/schemas/" + schema
                errs = [e.message[:140] for e in validator(pointer).iter_errors(body)] if request else unknown({"$ref": pointer}, body)
                checked += 1
                shown.add(schema)
                if errs:
                    fail(f"{name}: inline example vs {schema}: {errs[:4]}")
                else:
                    print("ok  ", name + ": inline", "->", schema)
                break
    print(f"{name}: {checked - before} examples checked")
for _, schema, _ in INLINE:
    if schema not in shown:
        fail(f"no inline example of {schema} was found: the guide's example changed its fields, or INLINE is stale")
print(f"{checked} examples checked, {problems} problem(s)")
sys.exit(1 if problems else 0)
