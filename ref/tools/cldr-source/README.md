# CLDR release 49 source files

Five files of Unicode CLDR's `common/` tree, unchanged, fetched from
`https://raw.githubusercontent.com/unicode-org/cldr/release-49/common/<path>` on 2026-11-29 and verified
byte-identical against that URL again when this package was written:

| File here | CLDR path |
|---|---|
| `validity-region.xml` | `validity/region.xml` |
| `validity-subdivision.xml` | `validity/subdivision.xml` |
| `supplemental-subdivisions.xml` | `supplemental/subdivisions.xml` |
| `supplemental-data.xml` | `supplemental/supplementalData.xml` |
| `supplemental-metadata.xml` | `supplemental/supplementalMetadata.xml` |

`tools/gen_regions.py` reads only these five files to write `registry/regions.json`, by the rule its docstring
states, with no entry and no exclusion added by hand: tests enforce no network, so the
generator (and anyone reproducing it) needs these vendored alongside it rather than fetching them each run. They
are CLDR data under the Unicode License V3 (`registry/UNICODE-LICENSE.txt`, shipped beside `regions.json`), kept
here, not under `registry/`, since they are the generator's input and not the published file.

A later specification version that moves to a newer CLDR release replaces these five files and regenerates
`regions.json`; nothing else changes by hand.
