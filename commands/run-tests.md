---
description: Run the product's tests in the gate's confined container, on the committed tree. The gate starts the run; this changes no gate state.
---
The gate is running the product's tests on the current commit (this command started the run). Uncommitted changes are not in it: commit first, then call this again.

What runs and where (the operator adopted both files; you cannot change them here):
- product-tests.yaml's unit-level targets, else product-tools.yaml `tests.command`;
- then its `ui` targets (Playwright end-to-end tests), in a second, live run: the gate starts the app from `live.compose` in the confined runner and runs each `ui` target against it in the gate's Chromium image, with the app's origin in `BASE_URL` and `PLAYWRIGHT_BASE_URL`. Playwright does not run outside the sandbox, so this is the way to run end-to-end tests; pin `@playwright/test` to the version the gate's image carries;
- in a container with no network but the install step's proxy, on the image `tests.runner` builds from the product's Dockerfile, else the gate's Node image;
- with the gate's service containers in `tests.services` (a PostgreSQL the tests reach at `DATABASE_URL`), on the product's image when the entry has `build:`.

Your session cannot reach a database on 127.0.0.1 and must not start containers itself: this is the supported way to run integration tests.

Read `.sdlc/cache/testrun.json` until its `status` is no longer `running` (a run takes minutes: wait between reads). It gives each target's counts, the failures, the images used and `log`, the run's log under `.sdlc/evidence/dev/`. `kept` names each target's JUnit file and each service's log (the test database's), copied to `.sdlc/cache/testrun/<run>/` (the last 5 runs are kept): read them after a failing run. `fail` means a test failed or a target wrote no report; `unknown` means the run could not happen (read `failures`). The result is not evidence for APPROVE: the phase's validators run the tests again.
