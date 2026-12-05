# INC-{{n}}: {{short title}}

Copy to `sdlc/operate/incidents/INC-<n>.md`, one file per incident (OP4). An open SEV1 blocks FEATURE until it is
resolved. A resolved incident needs every field and a Link; a resolved SEV1 or SEV2 also needs the postmortem (OP5).

- **Time:** {{YYYY-MM-DDTHH:MMZ, when it started}}
- **Severity:** {{SEV1 | SEV2 | SEV3 | SEV4}}
- **Impact:** {{who was affected, how, for how long}}
- **Cause:** {{what caused it}}
- **Fix:** {{what fixed it}}
- **Link:** {{HF-<hotfix id> | FC-<feature id> | rejected: <reason>}}
- **Status:** {{open | resolved}}

## Postmortem

{{SEV1 and SEV2: the timeline, the root cause, why the earlier phases did not catch it, and what changes}}
