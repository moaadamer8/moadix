# 0.9.7: scanner accuracy (row 6)

**Source.** `docs/ROUND-0.9-PLAN.md` section 3, row 6. The operator ruled on 2026-12-05 (plan section 5, ruling 1) to build all five parts as listed. For MF-67, the gate reads the root compose file and builds its `build:` entries, and `--target` ships with it. task-tracker findings: MF-76, MF-77, MF-67, MF-70, MF-68.

**Why.** In task-tracker's phase 9 the two scanners did not agree, and neither saw everything:
- Trivy rated a zlib CVE Medium where OSV gave CVSS 9.4. Six image findings were accepted as Medium or Low on Trivy's rating, and fixing them took two `REOPEN 7` rounds (seq 52, 55; MF-76).
- OSV never saw OpenSSL's five CVEs, because it was asked about `libssl3`, while OSV files the advisories under `openssl` (MF-77).
- The image the operator actually runs came from the root `docker-compose.yml`, which the gate never built (MF-67). A compose `build.target` was ignored by check-trivy and refused by the live checks (MF-70).
- Unknown-severity findings with no fix could never pass phase 9, whatever the operator accepted (MF-68).

## What was built

- **OSV is asked by source package (MF-77).** check-trivy now runs Trivy with `--list-all-pkgs`. For every package it lists, the gate asks osv.dev itself (`gate/v1/osvq.py`):
  - a distribution package by its source package and version (Trivy's `SrcName`, `SrcVersion`, `SrcRelease`, `SrcEpoch`), in the OSV ecosystem of the image's OS: `Alpine:v3.24`, `Debian:12` or `Ubuntu:24.04:LTS`;
  - a language package by its purl, without qualifiers.

  The fs scan, each declared image and each image the gate builds are all asked about.
- **The higher rating is taken (MF-76).**
  - Each Trivy vulnerability is joined with OSV's by CVE and package. Both the binary and the source name match, and Trivy's `VendorIDs` count as CVE aliases.
  - The finding's severity is the higher of the two, and the line says so, for example: `Trivy Medium, OSV Critical (ALPINE-CVE-2026-4738 CVSS 9.4); taken as Critical`.
  - OSV's severity is the CVSS v3.0/v3.1 base score of the record's vectors, computed in the gate. A record with only a v4 vector uses its own qualitative rating, or is unknown.
  - A vulnerability only OSV reports is added as a finding, marked `reported by OSV only`.
  - A fixed version OSV knows counts: a finding with a fix is fixable, and fails rather than going to residual risk.
  - The trivy-unfixed and APPROVE 9 rules apply to the merged severity. REVIEW 9 shows both ratings beside an unfixed finding.
- **A package that cannot be asked about fails.** It is a High finding, `osv:unmatched`, never counted as clean. Two cases: a distribution package for which Trivy gives no source package and version, and an OS with no OSV ecosystem (Wolfi, for example).
- **osv.dev unreadable is UNKNOWN**, never a pass. When nothing needs asking about, osv.dev is not called.
- **check-osv and committed SBOMs (MF-77).** osv-scanner still scans the lockfiles. In addition, for every committed CycloneDX SBOM in the tree, the gate asks osv.dev about each distribution component by its source package. The source comes from Trivy's `aquasecurity:trivy:Src*` properties or the purl's `upstream` qualifier, and the OS from the purl's `distro` qualifier. A component with no source is unmatched. Language components stay with osv-scanner.
- **Unknown without a fix (MF-68).** `UNFIXED_SEV` now includes `unknown`. Such a finding goes to the unfixed set, REVIEW 9 lists it, and only APPROVE 9 (or a policy's POLICY-ACCEPT of `unfixed-image`) accepts it. An Unknown with a fixed version still fails.
- **The root compose file (MF-67).**
  - check-trivy builds and scans each `build:` of the repository's root compose file (`compose.yaml`, `compose.yml`, `docker-compose.yaml` or `docker-compose.yml`) beside `live.compose`'s.
  - A context is taken relative to the compose file.
  - A build of the root Dockerfile with no target is the shipped image, built once.
- **`build.target` (MF-67, MF-70).**
  - Every gate build passes a compose `build.target` as `--target`: check-trivy and the live checks (`start_live`). The live checks no longer refuse the key.
  - The target must be a plain stage name, and one of the Dockerfile's `AS` stages, or the build fails naming the stages.
  - The same Dockerfile at two targets is two images. The evidence records the target.
- **The acceptance key.** An unfixed finding in an image built at a target is bound to (CVE, package, installed version, Dockerfile, target), and APPROVE 9 records the stage. A finding with no target keeps 0.8.2's key, so acceptances already in a ledger still hold.

## Network

The gate's own process sends queries to `https://api.osv.dev` only, from check-trivy and check-osv, never from product code. That host is already on the managed policy's list and the osv-scanner tool pin (`gate/config/tools.yaml`). No new host.

## Tests

**`tests/rel097`, new, 47 checks.** A fake trivy reports canned packages and vulnerabilities, and the OSV client reads fixture records from a file: a fixture gate never uses the network. Groups:
- **cvss (4):**
  - base scores against the specification's examples;
  - the v4 fallback;
  - the ecosystems;
  - the client's only host.
- **osv (17):**
  - Medium against CVSS 9.4 becomes Critical, says both, and the 0.9.6 control passes it;
  - High against Medium stays High;
  - libssl3 and libcrypto3 are asked about as openssl;
  - an OSV-only finding is reported with its fix, a record filed under the binary name is not used, and the count of packages asked is noted;
  - an OSV-only finding with no fix goes to the unfixed set;
  - OSV's fix makes a finding fixable;
  - an unmatched package fails, and so does an OS with no ecosystem;
  - a clean image passes;
  - osv.dev unreadable is UNKNOWN, unless there is nothing to ask;
  - `--list-all-pkgs` is passed;
  - an npm package is asked about by purl in the fs scan.
- **sbom (4):** a committed SBOM's libssl3 is found as openssl, with its fix; a component with no source is unmatched; npm components are left to osv-scanner.
- **unknown (3):** an Unknown with no fix is in the unfixed set (0.9.6 control: an ordinary failure); one with a fix still fails.
- **compose (12):**
  - the root `docker-compose.yml` build is scanned (0.9.6 control: never built);
  - a root build of the root Dockerfile is built once;
  - `--target app` is passed and the debug stage's High is not seen, while target `debug` finds it;
  - a target that names no stage fails;
  - the live checks accept `build.target` and refuse a malformed one;
  - `compose_build` and `build_argv` carry the target, and `start_live` uses it;
  - the key names the target and is unchanged without one;
  - APPROVE 9 records the stage.
- **docs (5)** and **guard (1).**

The engine double now honours `--target`. As the engine does, it refuses a stage that does not exist, and the image it records is the Dockerfile up to that stage.

**Regression.** `tests/run-all.sh --fixtures --keep-going` from a clean clone at d09b07f: `run-all: 34 suites, 32 passed, 2 failed, 0 not run; 2368 checks; 1498 s`. The two failures were test text that 0.9.7 made stale, not gate defects. rel081's 0.8.0 volumes control mixed 0.8.0's `confined.py` with 0.9.7's `check_exec.py`, which passes `build_argv` a target. rel082 expected the old "high/critical" wording of the empty-unfixed line. Both were fixed in 15af463 on release-0.9.8.

**Terminal-only.** `/bin/bash tests/run-all.sh`. The tool suite and the real-engine suite run the real trivy and Docker on the changed code.

## Limits

- **OSV is asked about every listed package.** An image of a few hundred packages adds one or two batch queries, plus one request per vulnerability record. Records are not cached between runs.
- **CVSS v4 is not computed.** A record with only a v4 vector uses its own rating, or is unknown. An unknown OSV rating never lowers Trivy's.
- **Ubuntu non-LTS releases and other distributions** (Wolfi, Chainguard, Rocky) have no ecosystem in the gate's table, so their packages fail as unmatched. Adding a row is a one-line change once a product needs it.
- **The trivy reports saved as evidence are Trivy's raw output.** The joined ratings appear in the check's findings and the unfixed set, not in those files.
- **A build of the root compose file uses the gate's build rules:** pinned FROM, pinned OS packages, no build args from the environment. A root compose build that breaks them fails check-trivy as "could not be built, so it was not scanned". Before 0.9.7 it was silently left out.
