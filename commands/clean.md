---
description: Remove files you created, or restore your own uncommitted edits of tracked files to the committed version. The gate acts only on writes it recorded you making; this takes no code and changes no gate state.
argument-hint: <path>...
---
The gate has run `/moadix:clean $ARGUMENTS` (this command did it). Read `.sdlc/cache/clean.json` for the result: `removed` (each path with its sha256), `restored` (each path, now as committed at HEAD) and `refused` (each path with its `reason`, and `operator_command` when the operator may do it instead).

The gate records every write it lets you make (Write, Edit, and the targets of a Bash command it can see) with the commit it was made on. CLEAN acts only on that record:
- **An untracked file** is removed when the record shows you creating it and nobody else changing it since. A directory is removed when CLEAN emptied it and you created it. This works for a file of any phase, including one the current phase's path map no longer lets you write.
- **A tracked file** is restored to HEAD when the record shows your writes to it since the current commit, starting from the committed bytes, and nobody changed it after your last write. An edit the operator made, before or after yours, is never undone.

Everything else is refused, with its reason: a file the record does not show you creating (the operator's, or one npm, docker or a test run wrote), an edit made before the current commit, a protected path (gate state, Claude Code configuration, secrets, `.git`), a link, a path outside the product. For those, tell the operator the `operator_command`; do not try another way to remove them.

Each CLEAN that removed or restored something is recorded in the gate's journal, with the paths and their digests, and countersigned by the operator's next code.
