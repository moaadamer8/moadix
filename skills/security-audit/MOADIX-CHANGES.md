# MOADIX changes: security-audit

- Upstream: https://github.com/cloudflare/security-audit-skill
- Commit: c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 (2026-09-14, "Clarify guidance and full audit modes")
- Path: `skills/security-audit/`
- Licence: MIT, `Copyright (c) 2025-2026 Cloudflare, Inc.` (the repository-root LICENSE, checked to be the MIT text, copied as `LICENSE`)
- Vendored: 2026-12-05, for SV18 (Amendment 4 section 12): the deep security audit of phase 9 and of onboarding phase B.

## What is vendored

Every file of `skills/security-audit/` at the pinned commit, except the two upstream test files (`validate-findings.test.cjs`, `validate-coverage-ledger.test.cjs`): they test the validators, which the gate does not run (see Known gaps). `MOADIX-UPSTREAM.sha256` lists each vendored file with its upstream hash.

## Changes

1. **SKILL.md** (adaptation): a section "Under MOADIX (read this first)" inserted after the frontmatter. Nothing upstream is removed or reworded. It says:
   - the MOADIX gate is the parent;
   - three MOADIX verifier roles carry the full audit mode (`moadix:sa-hunter`, `moadix:sa-coverage-critic` and `moadix:sa-verifier`);
   - each role writes only its evidence file under `.sdlc/cache/verify/<phase>/security-audit/<role>/evidence/`, not the home directory;
   - target code never runs (a verifier's Bash is read-only), so a lead that needs execution stays `needs_validation`, as the skill already says when its sandbox controls are unavailable;
   - findings only, never a verdict;
   - the JSON shapes are the brief's.

All the other files are byte-identical to upstream.

Reviewed for self-approve, mark-done, auto-advance and commit/merge/ship instructions: none found. The skill describes fixes and "does not modify target source"; it writes no commit, opens no PR and advances to nothing.

## Grep allowlist

See `MOADIX-GREP-ALLOW.tsv`. Every row is descriptive security vocabulary about the audited system:

- approvals the target grants (action-confirmation binding, double-approve races, biometric approvals);
- merges inside the target (deep merge, merged mobile manifests);
- the audit's own record merging (the parent merging verifier corrections);
- deployed controls the audit reads but must not probe;
- what the coverage critic checks.

One more row is MOADIX's own adaptation text, which forbids a verdict.

## Known gaps (not changed)

- **The validators are not run.** Upstream checks `findings.json` and `coverage-ledger.json` with `validate-findings.cjs` and `validate-coverage-ledger.cjs` (Node). The gate runs no Node in its trusted path, so it checks the evidence itself (gate/verify.py): the stamp, the citations, one record per candidate, the statuses, severity only on `confirmed`, and a blocker on `needs_validation`. Neither the files nor `report-schema.json` are enforced byte for byte.
- **Execution is never available.** Upstream's sandboxed local reproduction (OS-enforced sandbox, scratch roots, parent-side promotion) is not offered. Under MOADIX a verifier cannot run target code at all, so every execution-dependent lead is `needs_validation`, and MOADIX's triager or the operator settles it.
- **Profiles.** The gate always asks for `standard`. `quick` and `deep`, budgets and prior-run carry-over are not wired. Each run is the whole repository at HEAD.
