# Operate (phase 13)

Phase 13 opens with the product's first release and stays open. The gate reads this file as committed when the
operator sends STATUS or opens a session; an item missing, wrong or overdue appears there. Nothing here blocks feature
work, except an open SEV1 incident (`sdlc/operate/incidents/INC-n.md`), which blocks FEATURE. Replace every `{{...}}`.

## OP1 SLOs

One line per SLO, each with its target and the threshold that alerts (from the PRD's P10 and the HLD's H12).

- **SLO-1:** {{what is measured}} | **Target:** {{e.g. 99.5% over 30 days}} | **Alert:** {{e.g. below 99% over 1 hour}}

## OP2 Synthetic checks

The top three user journeys, each with the uptime or synthetic check that exercises it (in the product's own
monitoring, not MOADIX).

- **Journey:** {{journey 1}} | **Check:** {{tool, URL or script, and interval}}
- **Journey:** {{journey 2}} | **Check:** {{...}}
- **Journey:** {{journey 3}} | **Check:** {{...}}

## OP3 Error tracking

- **Error tracking:** {{tool and project}}
- **Deliberate error test:** {{YYYY-MM-DD}} - {{committed evidence, e.g. docs/ops/deliberate-error.md}}

## OP6 Restore drill

- **Restore drill cadence:** {{n}} days
- **Last restore drill:** {{YYYY-MM-DD}} - {{committed evidence, e.g. docs/ops/restore-drill-YYYY-MM-DD.md}}

## OP7 Dependency and CVE watch

Nothing to write: the gate re-runs OSV and Trivy on the released commit when STATUS finds the last scan missing, of an
older release, or older than 30 days. A high or critical finding appears in STATUS; a HOTFIX or a FEATURE closes it.

## OP8 Cost review

- **Cost review cadence:** {{n}} days
- **Last cost review:** {{YYYY-MM-DD}} - {{against R7's figure: what was spent, what changed}}

## OP9 Feedback

One line per item. Closed is `HOTFIX <id>`, `FEATURE <id>` (the ledger must have it), `rejected: <reason>`, or `open`.

- **FB-1:** {{the feedback}} | **Closed:** {{open}}

## OP10 Tool pins and Claude Code

- **Tool-pin review cadence:** {{n}} days
- **Last tool-pin review:** {{YYYY-MM-DD}} - {{pins checked; the Claude Code version in use}}
