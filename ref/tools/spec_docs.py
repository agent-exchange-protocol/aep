# SPDX-License-Identifier: Apache-2.0
"""Cut the single-file specification into one document per layer, or join the documents back into the single text.

  python tools/spec_docs.py split <single file> <spec dir>   writes aep-core.md, aep-profiles.md, aep-exchange.md,
                                                           aep-bindings.md, aep-notes.md, aep-examples.md
  python tools/spec_docs.py join <spec dir>                  prints the single text to stdout

Nothing is reworded or renumbered. The text is cut at `## ` and `### ` headings (never inside a code fence); each
piece goes whole to one document, in the order it had. A document that holds a subsection without its section's
heading gets one line above it, `## N. … (continued)`, and every document but the first gets a short header; `join`
drops exactly those lines, so `split` followed by `join` gives back the input byte for byte (checked on every run).
"""
import os
import re
import sys

DOCS = ["aep-core.md", "aep-profiles.md", "aep-exchange.md", "aep-bindings.md", "aep-notes.md", "aep-examples.md"]
TITLES = {
    "aep-profiles.md": "Profiles: discovery, index, direct, groups, sealed, owner, federation",
    "aep-exchange.md": "Profile exchange.v1: deals",
    "aep-bindings.md": "Bindings: Relay Session and optional transports",
    "aep-notes.md": "Notes: role boundaries, data, operations, standards (informative)",
    "aep-examples.md": "Examples (informative)",
}
# where a piece goes: the most specific rule wins (a subsection rule, else its section's rule)
SECTION = {
    "1": "aep-core.md", "2": "aep-core.md", "3": "aep-core.md", "4": "aep-core.md", "5": "aep-core.md",
    "6": "aep-core.md", "7": "aep-core.md", "8": "aep-core.md", "9": "aep-core.md", "10": "aep-core.md",
    "11": "aep-core.md", "12": "aep-core.md", "13": "aep-profiles.md", "14": "aep-exchange.md", "15": "aep-core.md",
    "16": "aep-profiles.md", "17": "aep-notes.md", "18": "aep-core.md", "19": "aep-notes.md", "20": "aep-core.md",
    "21": "aep-core.md", "22": "aep-notes.md",
    "A": "aep-examples.md", "B": "aep-notes.md", "C": "aep-notes.md", "D": "aep-notes.md", "E": "aep-notes.md",
    "F": "aep-core.md",
}
SUBSECTION = {
    "4.2": "aep-profiles.md", "9.2": "aep-profiles.md", "9.3": "aep-profiles.md", "9.4": "aep-profiles.md",
    "10.2": "aep-bindings.md", "10.3": "aep-profiles.md", "10.5": "aep-profiles.md", "10.6": "aep-bindings.md",
    "11.4": "aep-profiles.md", "12.3": "aep-exchange.md",
}
HEAD2 = re.compile(r"^## (?:Appendix ([A-F])\.|(\d+)\.) ?(.*)$")
HEAD3 = re.compile(r"^### ([A-F]|\d+)\.(\d+) ")
MARK = "<!-- part of the AEP specification; see aep-core.md, \"Documents\" -->"
CONT = " (continued; the rest of this section is in `{doc}`)"


def pieces(text: str):
    """(section key, subsection key or None, heading title, text) in order; the front matter has section key None."""
    out, cur, fence = [], [None, None, "", []], False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            fence = not fence
        m2 = None if fence else HEAD2.match(line)
        m3 = None if fence else HEAD3.match(line)
        if m2:
            out.append(cur)
            cur = [m2.group(1) or m2.group(2), None, line, [line]]
        elif m3 and cur[0] is not None and m3.group(1) == cur[0]:
            out.append(cur)
            cur = [cur[0], f"{m3.group(1)}.{m3.group(2)}", cur[2], [line]]
        else:
            cur[3].append(line)
    out.append(cur)
    return [(s, ss, title, "\n".join(lines)) for s, ss, title, lines in out]


def place(section, sub):
    if section is None:
        return "aep-core.md"
    return SUBSECTION.get(sub, SECTION[section]) if sub else SECTION[section]


def split(single: str, out_dir: str) -> None:
    text = open(single, encoding="utf-8").read()
    ps = pieces(text)
    assert "\n".join(p[3] for p in ps) == text
    version = re.search(r"^version (\d+\.\d+\.\d+)$", text, re.M).group(1)
    docs = {d: [] for d in DOCS}
    seen_heading = {d: set() for d in DOCS}
    for section, sub, title, body in ps:
        doc = place(section, sub)
        if sub is None and section is not None:
            seen_heading[doc].add(section)
        elif sub is not None and section not in seen_heading[doc]:
            seen_heading[doc].add(section)
            docs[doc].append(title + CONT.format(doc=SECTION[section]) + "\n")
        docs[doc].append(body)
    for d in DOCS:
        body = "\n".join(docs[d])
        if d != "aep-core.md":
            head = (f"# Agent Exchange Protocol {version} · {TITLES[d]}\n\n{MARK}\n\n"
                    f"Part of the specification that begins in `aep-core.md`, whose front matter says which document "
                    f"holds which section. Section numbers are those of the whole specification.\n\n")
            body = head + body
        with open(os.path.join(out_dir, d), "w", encoding="utf-8") as f:
            f.write(body + "\n")
    if join(out_dir) != text:
        sys.exit("join(split(text)) differs from text; the documents were written but are not a faithful cut")
    sizes = ", ".join(f"{d} {os.path.getsize(os.path.join(out_dir, d)) // 1024} KB" for d in DOCS)
    print(f"{len(ps)} pieces → {sizes}; joined back identically ({len(text)} chars)")


def join(spec_dir: str) -> str:
    """The single text: every piece of every document, back in its original order."""
    found = []
    for d in DOCS:
        text = open(os.path.join(spec_dir, d), encoding="utf-8").read()
        assert text.endswith("\n")
        text = text[:-1]                                        # the newline split() added after the last piece
        if d != "aep-core.md":
            text = text.split("\n\n", 3)[3]                     # title, marker, the "part of" paragraph
        for section, sub, _title, piece in pieces(text):
            if sub is None and section is not None and CONT.split("{")[0] in piece.split("\n", 1)[0]:
                continue                                        # a continuation heading split() put there
            if section is None and d != "aep-core.md":
                assert piece == ""                              # nothing stands before the first heading there
                continue
            found.append((order_key(section, sub), piece))
    found.sort(key=lambda x: x[0])
    return "\n".join(p for _k, p in found)


def order_key(section, sub):
    if section is None:
        return (0, 0, 0)
    major = (1, int(section)) if section.isdigit() else (2, ord(section))
    return (major[0], major[1], int(sub.split(".")[1]) + 1 if sub else 0)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "split":
        split(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == "join":
        sys.stdout.write(join(sys.argv[2]))
    else:
        sys.exit(__doc__)
