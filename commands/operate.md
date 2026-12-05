---
description: How MOADIX phase 13 (Operate) works after a release: the operate record, incidents, the gate's CVE watch and what STATUS shows. Changes no gate state.
---
Phase 13 is the site reliability record of a released product (Amendment 4 section 3). It opens with the product's first release (the first `APPROVE 11`, or an onboarded product's `APPROVE B`) and stays open. Nothing approves it, and it is not a ledger phase. The gate reads it when the operator sends STATUS or opens a session, never on an agent schedule. Continuous monitoring belongs in the product's own CI and hosting.

**Where it lives.** `sdlc/operate/` is writable in every scope from the release on, during a feature or a hotfix too. Templates are in the plugin's `templates/operate/`. The gate reads the files **as committed**, so commit them.

**`sdlc/operate/13-operate.md`:**

- **OP1:** SLOs, each with its target and alert threshold: `- **SLO-n:** ... | **Target:** ... | **Alert:** ...`.
- **OP2:** synthetic checks of the top three journeys: `- **Journey:** ... | **Check:** ...`, at least three.
- **OP3:** `- **Error tracking:** <tool>` and `- **Deliberate error test:** YYYY-MM-DD <committed evidence path>`.
- **OP6:** `- **Restore drill cadence:** <n> days` and `- **Last restore drill:** YYYY-MM-DD <committed evidence path>`. The drill is overdue past its cadence.
- **OP8:** `- **Cost review cadence:** <n> days` and `- **Last cost review:** YYYY-MM-DD ...`, against the research's R7 cost model.
- **OP9:** feedback items, `- **FB-n:** ... | **Closed:** ...`. Closed is `HOTFIX <id>`, `FEATURE <id>` (the ledger must have it), `rejected: <reason>`, or `open`.
- **OP10:** `- **Tool-pin review cadence:** <n> days` and `- **Last tool-pin review:** YYYY-MM-DD ...`, covering the pins and the Claude Code version.

**`sdlc/operate/incidents/INC-n.md`, one file per incident:**

- **OP4:** the fields `- **Time:**`, `- **Severity:**` (SEV1 to SEV4), `- **Impact:**`, `- **Cause:**`, `- **Fix:**`, `- **Link:**` and `- **Status:**` (open or resolved).
  - The Link is `HF-<hotfix id>` or `FC-<feature id>`, and the ledger must have it; or `rejected: <reason>`.
  - A resolved incident needs every field.
- **OP5:** a resolved SEV1 or SEV2 also needs a `## Postmortem` section.

**OP7 is the gate's.** OSV and Trivy are re-run on the released commit (check-scanners, evidence under `.sdlc/evidence/13/`). STATUS or a new session starts the scan when the last one is missing, is of an older release, or is older than 30 days. Its result appears in the next STATUS. A high or critical finding is an item, and a HOTFIX or a FEATURE closes it. Nothing for you to write.

**What it blocks.** Items appear in STATUS and at session start, each overdue one marked OVERDUE. None blocks feature work, except an **open SEV1 incident**: it refuses FEATURE until it is resolved. A HOTFIX is still allowed.
