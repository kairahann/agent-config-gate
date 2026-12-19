# Run acg before a commit

The [native Git hook](../examples/git-hooks/pre-commit) checks the entire working project with `--scope project --no-path-probe`. It does not build or download anything. It needs Git and a local `acg` binary, not a hook framework.

**Working tree, not staged snapshot:** unstaged changes can block a commit or make the working copy pass when the staged version would fail. Keep CI on the committed revision. The hook uses the project's policy and the same [exit rules](../README.md#what-blocks-a-merge) as `acg check`.

## Choose a binary

Build `acg` in a trusted source copy with `cargo build --offline --locked --release`. Put the binary on `PATH` as `acg`, or export `ACG_BIN` with its absolute path in the environment that starts Git. For example, from the source root in a POSIX shell or Git Bash:

```sh
export ACG_BIN="$PWD/target/release/acg"  # On Windows use acg.exe
```

On Windows, in PowerShell:

```powershell
$env:ACG_BIN = (Resolve-Path .\target\release\acg.exe).Path
```

The variable lasts for this session. A GUI client needs the same setting or a binary on its own `PATH`. A missing binary stops the commit.

## Install in one repository

Open a POSIX shell or Git Bash at the root of the target repository. Set `source_dir` to the absolute path of the reviewed `agent-config-gate` checkout (use `source_dir="$PWD"` for that checkout itself). The following copies a local snapshot. It stops for a custom hooks directory or an existing hook.

```sh
source_dir="/path/to/agent-config-gate"
(
  set -eu
  if git config --get core.hooksPath >/dev/null; then
    echo 'Custom hooksPath: integrate with your existing hooks instead.' >&2
    exit 1
  fi
  hook=$(git rev-parse --git-path hooks/pre-commit)
  if [ -e "$hook" ] || [ -L "$hook" ]; then
    echo 'An existing pre-commit hook was left in place.' >&2
    exit 1
  fi
  mkdir -p "$(dirname "$hook")"
  cp -n "$source_dir/examples/git-hooks/pre-commit" "$hook"
  chmod +x "$hook"
)
```

If you already use a hook manager, add `acg check --project . --scope project --no-path-probe` to its existing sequence and propagate nonzero status. Do not replace the existing hook.

## Test and remove

With Git 2.36 or newer, run `git hook run pre-commit` from the target root without creating a commit. The script passes the CLI status through; Git blocks the commit for any nonzero status. If Git cannot find the binary, check `ACG_BIN` and `PATH` in the same shell.

To uninstall, inspect the path printed by `git rev-parse --git-path hooks/pre-commit`. Remove only the copy you installed. If you integrated the command into another hook, remove just that command.
