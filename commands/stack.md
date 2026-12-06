---
description: Start, stop, restart or ask the status of the product's live stack. The gate runs the adopted command with the operator's Keychain secret; this takes no code and changes no gate state.
argument-hint: start|stop|restart|status
---
The gate is running `/moadix:stack $ARGUMENTS` for you (this command started it). You never see or handle the stack's secret: the gate reads the dotenvx key from the operator's Keychain and gives it only to the command it runs.

What runs (the operator adopted it; you cannot change it here): the `stack:` commands of `.sdlc/product.yaml`, which are the start, stop and status commands of the approved 6b runbook. `restart` is stop, then start.

What the gate checks first:
- `start` and `restart` run the committed tree, and the gate names that commit: commit first. They run from phase 7 on (after APPROVE 6b), at most 30 times an hour.
- One stack command at a time: a second call while one runs is refused.

Read `.sdlc/cache/stack.json` until its `status` is no longer `running` (a start can take minutes: wait between reads). It gives `exit` (and `steps` for a restart), `commit`, a redacted tail of the output in `output`, and for `status` the running `services` and the `ready` URL's answer. When the output held the secret, it is not returned: `output_withheld` is true and `output` says so. `error` says why nothing ran (for example, the Keychain item is missing: tell the operator the command it names).

Every run is recorded in the gate's journal and countersigned by the operator's next code.

Once `stack:` is adopted, the live stack is reached only through this command: the gate refuses `docker inspect`, `exec`, `cp`, `export` and `commit` on its containers, `docker compose exec`, `config` and `cp` against its project (or with no `-p`), and `dotenvx run`, `get` and `decrypt` with its env files (SI-3). A test stack under its own project name (for example `<project>-test`) is not affected.
