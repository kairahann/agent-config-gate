# One rule, one change

Build `acg` once with `cargo build --offline --locked --release`. Run the following commands individually from the repository root. On Windows use `.\target\release\acg.exe` in place of `./target/release/acg`.

## Before

The [original rule](before/.agents/rules/coding-style.md) uses `trigger: alwaysOn`. Inspect the report:

```bash
./target/release/acg scan --project examples/demo/before --scope project --runtime antigravity --no-path-probe
```

`scan` reports `R08a` and exits `0`. The report also shows `Prefix: 0 B` and `Rules: 0 B` even though the rule file is 70 B: the Antigravity profile counts only `trigger: always_on` rules in the modeled startup prefix, so the invalid trigger keeps this rule out of that total. After the fix, the corrected rule adds 71 B. To apply the default policy to the same files:

```bash
./target/release/acg check --project examples/demo/before --scope project --runtime antigravity --no-path-probe
```

Expect exit `1`. The Antigravity profile does not recognize `alwaysOn`.

## After

The [corrected rule](after/.agents/rules/coding-style.md) changes only the trigger to `always_on`.

```bash
./target/release/acg check --project examples/demo/after --scope project --runtime antigravity --no-path-probe
```

Expect exit `0` with no findings or skips. Both versions are included so you can repeat the comparison without editing files.

## Expanded rule size

Here the rule stays fixed. Only the final line ending in its local include changes. `R01` counts the LF-normalized startup prefix. `R12a` counts raw bytes in the rule and its include, so one extra carriage return crosses the limit.

| Ending in `notes.md` | Expanded raw bytes | Modeled prefix | Findings | `check` exit |
|---|---:|---:|---|---:|
| LF | 24,000 | 24,000 B | `R01` warning | `0` |
| CRLF | 24,001 | 24,000 B | `R01` warning, `R12a` error | `1` |

From the repository root, run this in Python 3 after building the release binary. It uses the standard library and removes the temporary project on exit.

```python
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import os

acg = Path("target/release") / ("acg.exe" if os.name == "nt" else "acg")
rule = b"---\ntrigger: always_on\n---\n@[notes](../../notes.md)\n"
body = b"x" * (24_000 - len(rule) - 1)
with TemporaryDirectory() as folder:
    project = Path(folder)
    rules = project / ".agents/rules"
    rules.mkdir(parents=True)
    (rules / "size.md").write_bytes(rule)
    for label, ending in [("LF", b"\n"), ("CRLF", b"\r\n")]:
        (project / "notes.md").write_bytes(body + ending)
        result = run([str(acg), "check", "--project", folder, "--scope", "project",
                      "--runtime", "antigravity", "--no-path-probe"])
        print(f"{label}: exit {result.returncode}", flush=True)
```
