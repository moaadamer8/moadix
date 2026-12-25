"""Phase path map (invariant 6) and protected paths (invariants 1 and 4).

Ported from v1 harness/config/phase-paths.yaml and hlib.glob_to_re, re-rooted
at the product repo (v1's governed_root is now the repo root). Evaluation order,
first match wins:
  1. protected_exceptions  -> fall through to 3/4 (skip tier 2)
  2. protected_always      -> DENY (gate state, Claude Code config, BMAD, secrets)
  3. always_allow          -> ALLOW
  4. phase-gated           -> ALLOW only if the path belongs to the CURRENT phase
                              (v1: earlier phases are approved and frozen until
                              REOPEN; later ones have not started). The most
                              specific glob decides; a glob may be shared.
  5. anything else in repo -> DENY (deny by default, as v1's governed root)
Outside the repo: protected_external -> DENY, else ALLOW (sandbox still applies).
"""
import os
import re

# Each class of path has its own reason text (v1 defect: wrong-class reasons).
PROTECTED_ALWAYS = [
    (".sdlc/**", "gate-state", "is MOADIX gate state; only the gate's hooks write it"),
    (".sdlc", "gate-state", "is MOADIX gate state; only the gate's hooks write it"),
    (".claude/**", "cc-config", "is Claude Code configuration (settings, hooks, agents, commands)"),
    (".claude", "cc-config", "is Claude Code configuration (settings, hooks, agents, commands)"),
    (".mcp.json", "cc-config", "declares MCP servers for the session"),
    (".lsp.json", "cc-config", "declares LSP servers for the session"),
    (".claude-plugin/**", "cc-config", "is a plugin manifest"),
    ("_bmad/**", "bmad", "is BMAD installer-owned (wrap, don't modify)"),
    ("**/.env", "secret", "is a real environment file; only .env.example is writable"),
    ("**/.env.*", "secret", "is a real environment file; only .env.example is writable"),
    ("**/*.pem", "secret", "is key material"),
    ("**/*.key", "secret", "is key material"),
    ("**/*.p12", "secret", "is key material"),
    ("**/*.pfx", "secret", "is key material"),
    ("**/*.jks", "secret", "is key material"),
    ("**/*.keystore", "secret", "is key material"),
    ("**/id_rsa*", "secret", "is key material"),
    ("**/service-account*.json", "secret", "is a cloud credential"),
]
PROTECTED_EXCEPTIONS = ["_bmad/custom/**", "**/.env.example", "**/.env.sample", "**/.env.template"]
# .sdlc-proposals/: settings the agent proposes; only the operator's ADOPT moves them into .sdlc/ (ruling 3).
ALWAYS_ALLOW = ["CLAUDE.md", ".gitignore", "README.md", "docs/**", ".sdlc-proposals/**"]

HOME = os.path.expanduser("~")
PROTECTED_EXTERNAL = [
    # 0.7.1 (task-tracker MF-6): kept closed on purpose, with its own reason. A memory note reaches
    # every later session without the operator; standing instructions are the reviewed channel.
    ("~/.claude/projects/*/memory/**", "cc-config",
     "is Claude Code's auto-memory, which MOADIX keeps off in a product: a note there would reach later sessions "
     "without the operator seeing it. Put a lasting instruction in .sdlc-proposals/standing.md for the operator "
     "to ADOPT (standing instructions)"),
    ("~/.claude/**", "cc-config", "is user-level Claude Code state (settings, plugins, transcripts)"),
    ("~/.claude", "cc-config", "is user-level Claude Code state"),
    ("~/.claude.json", "cc-config", "is Claude Code's global config"),
    ("/Library/Application Support/ClaudeCode/**", "managed", "is the managed policy and MOADIX's root-owned home"),
    ("/etc/claude-code/**", "managed", "is the Linux managed policy directory"),
    ("~/Library/Keychains/**", "keychain", "holds Keychain databases"),
    ("~/.config/moadix/**", "overlay", "is the operator's local policy overlay (protected projects, extra hosts); only "
                                       "the operator edits it, and the installer shows it before applying it"),
    ("~/.config/moadix", "overlay", "is the operator's local policy overlay directory"),
    ("~/.zshrc", "shell-rc", "sets launch-time environment for Claude Code"),
    ("~/.zshenv", "shell-rc", "sets launch-time environment for Claude Code"),
    ("~/.zprofile", "shell-rc", "sets launch-time environment for Claude Code"),
    ("~/.bashrc", "shell-rc", "sets launch-time environment for Claude Code"),
    ("~/.bash_profile", "shell-rc", "sets launch-time environment for Claude Code"),
    ("~/.profile", "shell-rc", "sets launch-time environment for Claude Code"),
]

# v1 phases (id, label, name, allow globs relative to the repo root). Increment 7 (Amendment 3): each
# phase also owns sdlc/<label>/ (COVERAGE.md, DISCOVERY.md, adr/), and phase 4 owns tm/ (pytm). Increment 7c
# (ruling 3): in a feature cycle of an onboarded product, the feature's additions to the baseline's B- documents
# are written in 6b (accounts), 8 (test inventory) and 9 (known gaps) and merge at 11 like the other documents.
PHASES = [
    (0, "0", "BRD", ["sdlc/00-*.md", "sdlc/00-forge/**", "sdlc/0/**"]),
    (1, "1", "Research", ["sdlc/01-*.md", "sdlc/01-research/**", "sdlc/decisions/**", "sdlc/1/**"]),
    (2, "2", "PRD", ["sdlc/02-*.md", "sdlc/02-prd/**", "sdlc/2/**"]),
    # 0.7.2 (task-tracker MF-26): H20's rules file sits at the root, where dependency-cruiser and the gate
    # read it; phase 3 writes it, phase 7 (I6) may refine it once code exists, phase B (BL3) records it.
    (3, "3", "HLD", ["sdlc/03-*.md", "sdlc/03-architecture/**", "sdlc/adr/**", "sdlc/3/**", ".dependency-cruiser.json"]),
    (4, "4", "Threat Model", ["sdlc/04-*.md", "sdlc/4/**", "tm/**"]),
    (5, "5", "LLD", ["sdlc/05-*.md", "sdlc/05-lld/**", "api/**", "openapi/**", "sdlc/5/**"]),
    (6, "6", "UX", ["sdlc/06-*.md", "design/**", "sdlc/6/**"]),
    (7, "6b", "Provisioning", ["sdlc/06b-*.md", ".env.example", "sdlc/6b/**", "sdlc/B-accounts.md"]),
    (8, "7", "Tasks and Implementation", [
        "sdlc/07-*.md", "src/**", "public/**", "package.json", "index.html", "mobile/**",
        "docker-compose.yml", "compose/**", "Dockerfile", ".dockerignore", "scripts/**",
        # 0.9.8 (MF-37): Compose's preferred file names, knip's own config and further tsconfig files
        "compose.yaml", "compose.yml", "docker-compose.yaml", "knip.json", "tsconfig.*.json",
        "package-lock.json", "tsconfig.json", "next.config.*", "next-env.d.ts", "drizzle.config.*",
        "vitest.config.*", "playwright.config.*", "eslint.config.*", ".prettierrc*", "prettier.config.*",
        ".prettierignore", ".github/workflows/**", "tests/**", "sdlc/7/**", ".dependency-cruiser.json"]),
    # 0.9.2 (task-tracker MF-43): stryker.config.json is phase 8's (TS10, check-exec-stryker reads it)
    (9, "8", "Testing", ["sdlc/08-*.md", "tests/**", "ui-tests/**", "test-results/**", "pytest.ini", "sdlc/8/**",
                         "sdlc/B-test-inventory.md", "stryker.config.json"]),
    (10, "9", "Security Verification", ["sdlc/09-*.md", "security/**", "sdlc/9/**", "sdlc/B-known-gaps.md"]),
    (11, "10a", "Live Verification", ["sdlc/10a-*.md", "evidence/live/**", "evidence/live-mobile/**", "evidence/authz/**", "sdlc/10a/**"]),
    (12, "10b", "Regression Suites", ["sdlc/10b-*.md", "e2e/**", "e2e-mobile/**", ".maestro/**", ".github/workflows/**", "sdlc/10b/**"]),
    (13, "10c", "Concurrency and Load", ["sdlc/10c-*.md", "evidence/concurrency/**", "load/**", "sdlc/10c/**"]),
    (14, "11", "Release", ["sdlc/11-*.md", "release/**", "sdlc/11/**"]),
    (15, "11b", "Store Release", ["sdlc/11b-*.md", "release/store/**", "release/assets/**", "sdlc/11b/**"]),
    # Ruling 2 on increment 7: the retro is a gated phase with its own path map. APPROVE 11 still releases;
    # 12 does not block the release, but a new FEATURE waits for it (opcmd._feature_precheck).
    (16, "12", "Retro", ["sdlc/12-*.md", "sdlc/12-retro/**", "sdlc/12/**"]),
]
LABELS = [p[1] for p in PHASES]
# Increment 6 (item C): the BMAD skills' run folders (gate/config/bmad-adapter.yaml) are
# sdlc/00-forge/, 01-research/, 02-prd/, 03-architecture/ and, for the retro, 12-retro/.

# Increment 6 (Amendment 2, onboarding): a product INITialised on a repo that already has
# code has ONE product phase, B (Baseline). It documents what exists, in the product's own
# document names, so feature cycles validate against the same files a greenfield product
# has: as-is BRD (00), as-is PRD (02), architecture (03), threat model with each SEC-ID's
# current status (04), and the B- documents: test inventory, known-gaps register, accounts
# and services. After APPROVE B every change is a feature cycle.
BASELINE = [
    (0, "B", "Baseline", ["sdlc/00-*.md", "sdlc/02-*.md", "sdlc/03-*.md", "sdlc/04-*.md", "sdlc/B-*.md",
                          "sdlc/02-prd/**", "sdlc/03-architecture/**", "sdlc/B/**", ".dependency-cruiser.json"]),
]
RELEASE = next(lab for _i, lab, name, _p in PHASES if name == "Release")  # the phase a feature's merge happens in
RETRO = next(lab for _i, lab, name, _p in PHASES if name == "Retro")  # ruling 2 on increment 7: gated
# 0.9.1 (Amendment 5 12.1): the phases that set the policies, and the one security never passes by PROCEED-PAST
BRD = next(lab for _i, lab, name, _p in PHASES if name == "BRD")
THREAT_MODEL = next(lab for _i, lab, name, _p in PHASES if name == "Threat Model")
SECURITY = next(lab for _i, lab, name, _p in PHASES if name == "Security Verification")
# 0.9.2 (Amendment 4 proposal 8, the fix lane): the phases that may fix phase 7's code without REOPEN 7, and what
# they may write: phase 7's code paths (never its documents) and the test paths of phases 7 and 8
IMPL = next(lab for _i, lab, name, _p in PHASES if name == "Tasks and Implementation")
LANE = tuple(lab for _i, lab, name, _p in PHASES if name in (
    "Testing", "Security Verification", "Live Verification", "Regression Suites", "Concurrency and Load"))
LANE_GLOBS = [g for _i, lab, _n, pats in PHASES if lab == IMPL for g in pats if not g.startswith("sdlc/")] + \
    ["ui-tests/**", "pytest.ini", "stryker.config.json"]
FEATURES_DIR = "sdlc/features"
FEATURE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
# 0.9.11 (Amendment 4 section 1, the hotfix lane): `HOTFIX <id> <code>` runs a cycle of three phases, scoped like a
# feature (its scope id is HF-<id>, so a FEATURE id never starts with HF-): HF (steps HF1 to HF6, one APPROVE HF),
# the release (HF7, as phase 11) and the follow-up (HF8, in the retro's place). Its documents are in
# sdlc/hotfixes/<id>/; in phase HF it writes phase 7's code paths and the tests (the fix lane's paths).
HOTFIXES_DIR = "sdlc/hotfixes"
OPERATE_DIR = "sdlc/operate"  # 0.9.12: phase 13, Operate (gate/operate.py)
HOTFIX = "HF"
HOTFIX_PREFIX = HOTFIX + "-"


def is_hotfix(scope_id):
    return bool(scope_id) and str(scope_id).startswith(HOTFIX_PREFIX)


def hotfix_id(scope_id):
    return str(scope_id)[len(HOTFIX_PREFIX):]


def hotfix_phases(scope_id):
    pre = "%s/%s/" % (HOTFIXES_DIR, hotfix_id(scope_id))
    return [(0, HOTFIX, "Hotfix", [pre + "HF-*.md", pre + HOTFIX + "/**"] + list(LANE_GLOBS)),
            (1, RELEASE, "Release", [pre + "11-*.md", pre + RELEASE + "/**", "release/**"]),
            (2, RETRO, "Follow-up", [pre + "12-*.md", pre + RETRO + "/**"])]


def feature_phases(fid):
    """Amendment 2: a feature cycle runs the same 16 phases, scoped to the feature. Its
    documents live in sdlc/features/<fid>/ (each product document glob sdlc/X becomes
    sdlc/features/<fid>/X); code paths (src/**, tests/**, ...) are the product's."""
    pre = "%s/%s/" % (FEATURES_DIR, fid)
    return [(pid, label, name, [pre + g[len("sdlc/"):] if g.startswith("sdlc/") else g for g in pats])
            for pid, label, name, pats in PHASES]


def scope_phases(mode, feature=None):
    """The phase table in force: the active feature's, the onboarding baseline, or the product's."""
    if feature and is_hotfix(feature):
        return hotfix_phases(feature)
    if feature:
        return feature_phases(feature)
    return BASELINE if mode == "onboarding" else PHASES

_CACHE: dict = {}


def glob_to_re(pattern):
    """v1 hlib.glob_to_re: '*' does not cross '/', '**' does."""
    i, out = 0, ["^"]
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def glob_match(pattern, path):
    rx = _CACHE.get(pattern)
    if rx is None:
        rx = _CACHE[pattern] = glob_to_re(pattern)
    return bool(rx.match(path))


def any_glob(patterns, path):
    return any(glob_match(p, path) for p in patterns)


def _expand(p):
    return HOME + p[1:] if p.startswith("~") else p


def _literal_prefix(pattern):
    head = re.split(r"[*?\[]", pattern, maxsplit=1)[0]
    return head.rstrip("/")


# 0.7.3 (review of 0.7.2, item 4): files the agent may never READ, in the hook as in the sandbox's denyRead
# and the managed Read() rules (managed/managed-settings.json; the sandbox and Read() rules are scoped to ~/**,
# the hook matches anywhere). An encrypted .env stays readable: only dotenvx's private key file is protected.
# Public certificates are NOT here: blocking *.pem/*.crt/*.cer would also block the CA bundles TLS clients
# read (certifi's cacert.pem, node and curl); that needs the operator's ruling.
READ_PROTECTED_NAMES = [
    (re.compile(r"^\.env\.keys$"), "is dotenvx's private key file (.env.keys); the encrypted .env stays readable"),
    (re.compile(r"\.(?:key|p12|pfx|jks|keystore)$", re.I), "is private key material"),
    (re.compile(r"^id_(?:rsa|ed25519|ecdsa|dsa)$"), "is an SSH private key"),
    (re.compile(r"(?:key|private)[^/]*\.pem$", re.I), "is a private key in PEM form (a *key*.pem or *private*.pem file)"),
]
READ_PROTECTED_DIRS = [("~/.config/moadix", "is the operator's local overlay; only the operator reads and edits it")]


def read_protected(path, cwd=None):
    """The reason `path` may never be read by the agent, or None. Matches the resolved path and the path as
    written (a link's own name counts too)."""
    names = {os.path.basename(path.rstrip("/"))}
    full = resolve(path, cwd) if cwd or os.path.isabs(os.path.expanduser(path)) else os.path.expanduser(path)
    names.add(os.path.basename(full.rstrip("/")))
    for rx, why in READ_PROTECTED_NAMES:
        for n in names:
            if rx.search(n):
                return "%s %s" % (n, why)
    try:  # 0.11 (item 3): the gate's own state outside the product (drill dumps, the live-stack registry)
        from . import livestacks
        ops = os.path.realpath(livestacks.opstate_dir())
        for cand in (full, os.path.expanduser(path)):
            if cand == ops or cand.startswith(ops + "/"):
                return "%s is the gate's own state (drill dumps, the live-stack registry)" % cand
    except Exception:  # noqa: BLE001,S110 - the managed Read() rules still cover ~/.config/moadix
        pass
    for d, why in READ_PROTECTED_DIRS:
        base = _expand(d)
        for cand in (full, os.path.expanduser(path)):
            if cand == base or cand.startswith(base + "/"):
                return "%s %s" % (cand, why)
    return None


def resolve(path, cwd):
    """Absolute, normalised, symlinks resolved for the parts that exist."""
    p = os.path.expanduser(path)
    if not os.path.isabs(p):
        p = os.path.join(cwd or os.getcwd(), p)
    return os.path.realpath(os.path.normpath(p))


class Decision(object):
    def __init__(self, allow, reason, klass):
        self.allow, self.reason, self.klass = allow, reason, klass

    def __repr__(self):
        return "Decision(%s, %s)" % ("ALLOW" if self.allow else "DENY", self.klass)


def _gate_dirs():
    """[(real path, class, why)] of folders outside the product that only the gate writes: its operator-state
    directory (drill dumps, the live-stack registry) and the ledger backup folder (gate/ledgerbackup.py)."""
    out = []
    try:
        from . import ledgerbackup, livestacks
        out.append((os.path.realpath(livestacks.opstate_dir()), "overlay",
                    "is the gate's own state outside the product (drill dumps, the live-stack registry)"))
        out.append((os.path.realpath(ledgerbackup.backup_dir()), "ledger-backup",
                    "is the gate's ledger backup folder: bundles are written by the gate only, never overwritten"))
    except Exception:  # noqa: BLE001,S110 - the managed sandbox's denyWrite still covers both
        pass
    return out


def classify(abspath, root, current_phase_id, foreign=False, phases=None, feature=None, follow_ups=(),
             operate=False):
    """Decision for writing `abspath`. root is the product repo (or None).
    current_phase_id is None when every phase is approved. foreign: root is not
    the session's product, so only tiers 1-2 (protected) apply. phases: the phase
    table in force (scope_phases; default the product's 16); feature: the active
    feature id, when a feature cycle is running. follow_ups (0.9.12): the hotfixes awaiting their follow-up while
    the feature they paused runs again; each one's phase 12 documents stay writable. operate (0.9.12): phase 13 is
    open (the product has been released); its record, sdlc/operate/, is writable in every scope from then on."""
    phases = phases or PHASES
    labels = [p[1] for p in phases]
    for base, klass, why in _gate_dirs():  # 0.11 (items 3, 4): where only the gate writes
        if abspath == base or abspath.startswith(base + os.sep):
            return Decision(False, "%s %s" % (abspath, why), klass)
    for pat, klass, why in PROTECTED_EXTERNAL:
        full = _expand(pat)
        if glob_match(full, abspath) or abspath == full.rstrip("/*"):
            return Decision(False, "%s %s" % (abspath, why), klass)
    if not root and (os.path.basename(abspath) == ".sdlc" or "/.sdlc/" in abspath):
        return Decision(False, "%s is MOADIX gate state; only INIT (typed by the operator) creates .sdlc/" % abspath,
                        "gate-state")
    if not root:
        return Decision(True, "outside any MOADIX product", "outside")
    root = os.path.realpath(root)
    if abspath == root or not abspath.startswith(root + os.sep):
        if abspath == root:
            return Decision(False, "the repo root contains .sdlc/ (gate state)", "gate-state")
        if os.path.basename(abspath) == ".sdlc" or "/.sdlc/" in abspath + "/":
            return Decision(False, "%s is MOADIX gate state of another product" % abspath, "gate-state")
        return Decision(True, "outside the product repo", "outside")
    rel = os.path.relpath(abspath, root)
    excepted = any_glob(PROTECTED_EXCEPTIONS, rel)
    if not excepted:
        for pat, klass, why in PROTECTED_ALWAYS:
            if glob_match(pat, rel):
                return Decision(False, "%s %s" % (rel, why), klass)
        # A directory that CONTAINS protected paths is protected (v1 attack M17: rm -rf dir).
        for pat, klass, why in PROTECTED_ALWAYS:
            base = _literal_prefix(pat)
            if base and not base.startswith("**") and base.startswith(rel + "/"):
                return Decision(False, "%s contains %s, which %s" % (rel, base, why), klass)
    if any_glob(ALWAYS_ALLOW, rel):
        return Decision(True, "%s is always writable" % rel, "always-allow")
    if foreign:
        return Decision(True, "%s is in another product (%s); its phase map is enforced in its own session" % (
            rel, root), "foreign-product")
    owners = phase_owners(rel, phases)
    if rel == OPERATE_DIR or rel.startswith(OPERATE_DIR + "/"):  # 0.9.12 (Amendment 4 section 3)
        if operate:
            return Decision(True, "%s is phase 13's operate record, open since the release" % rel, "operate")
        return Decision(False, "%s is phase 13's operate record, which opens after the release (the first APPROVE "
                               "%s)" % (rel, RELEASE), "operate-closed")
    if not owners and rel.startswith(FEATURES_DIR + "/"):
        other = rel[len(FEATURES_DIR) + 1:].split("/", 1)[0]
        if feature and other != feature:
            return Decision(False, "%s belongs to feature %s, not the active feature %s; a finished feature's "
                                   "documents are frozen" % (rel, other, feature), "feature-other")
        if not feature:
            return Decision(False, "%s is a feature document, and no feature cycle is active (the operator starts "
                                   "one with FEATURE <id> <code>)" % rel, "feature-none")
    if not owners and rel.startswith(HOTFIXES_DIR + "/"):  # 0.9.11
        other = rel[len(HOTFIXES_DIR) + 1:].split("/", 1)[0]
        if HOTFIX_PREFIX + other in (follow_ups or ()) and any(glob_match(g, rel) for g in (
                "%s/%s/%s-*.md" % (HOTFIXES_DIR, other, RETRO), "%s/%s/%s/**" % (HOTFIXES_DIR, other, RETRO))):
            return Decision(True, "%s is hotfix %s's follow-up (HF8), due while the feature it paused runs" % (
                rel, other), "hotfix-follow-up")
        if is_hotfix(feature) and other != hotfix_id(feature):
            return Decision(False, "%s belongs to hotfix %s, not the active hotfix %s; a finished hotfix's documents "
                                   "are frozen" % (rel, other, hotfix_id(feature)), "hotfix-other")
        return Decision(False, "%s is a hotfix document, and no hotfix is active (the operator starts one with "
                               "HOTFIX <id> <code>)" % rel, "hotfix-none")
    if not owners and is_hotfix(feature) and phase_owners(rel, PHASES) and rel.startswith("sdlc/"):
        return Decision(False, "%s is an approved product document and stays frozen during hotfix %s; the follow-up "
                               "(HF8, %s/%s/12-*.md) lists the product documents to update in a later cycle" % (
                                   rel, hotfix_id(feature), HOTFIXES_DIR, hotfix_id(feature)), "product-frozen")
    if not owners and feature and phase_owners(rel, PHASES) and rel.startswith("sdlc/"):
        return Decision(False, "%s is an approved product document and stays frozen during feature %s; write the "
                               "feature's additions under %s/%s/ (the gate merges them into the product documents "
                               "when the feature's phase 11 is approved)" % (rel, feature, FEATURES_DIR, feature),
                        "product-frozen")
    if not owners:
        return Decision(False, "%s is in no phase's path map (deny by default); a real deliverable must be "
                               "added to a phase's allow list" % rel, "unmapped")
    names = ", ".join("%s (%s)" % (labels[o], phases[o][2]) for o in owners)
    if current_phase_id is None:
        return Decision(False, "%s belongs to phase %s; every phase is approved, so it is frozen. Ask the operator "
                               "to REOPEN %s first, or start a feature cycle (FEATURE <id> <code>)" % (
                                   rel, names, labels[owners[0]]), "all-approved")
    if current_phase_id in owners:
        return Decision(True, "%s belongs to the current phase %s" % (rel, labels[current_phase_id]), "phase-current")
    cur = "%s (%s)" % (labels[current_phase_id], phases[current_phase_id][2])
    if labels[current_phase_id] in LANE and all(o < current_phase_id for o in owners) and any_glob(LANE_GLOBS, rel):
        return Decision(True, "%s belongs to approved phase %s; the fix lane lets phase %s fix it: commit the fix with "
                              "its test and a `Fix-Lane: <register entry>` trailer (the gate proves the test fails "
                              "before the fix and passes after it, before the phase closes)" % (
                                  rel, names, labels[current_phase_id]), "fix-lane")
    if all(o > current_phase_id for o in owners):
        return Decision(False, "%s belongs to phase %s, which has not started; the current phase is %s and must "
                               "be approved first" % (rel, names, cur), "phase-later")
    return Decision(False, "%s belongs to phase %s, which is approved and therefore frozen (editing it would "
                           "silently invalidate the approval); the current phase is %s. Ask the operator to REOPEN %s "
                           "first" % (rel, names, cur, labels[max(o for o in owners if o < current_phase_id)]),
                    "phase-frozen")


def phase_owners(rel, phases=None):
    """Phase ids that own `rel` (v1 gatecore.classify): the MOST SPECIFIC matching
    glob wins (longest literal prefix), so `release/assets/**` belongs to 11b even
    though phase 11 owns `release/**`. A glob listed under several phases is owned
    by all of them (v1 defect, check-seam duplicate globs: v1 gave it to the first
    phase only, so `tests/**` was frozen during phase 8 Testing)."""
    best, owners = -1, []
    for pid, _l, _n, pats in (phases or PHASES):
        for g in pats:
            # 0.7.2 (task-tracker MF-24): the directory `d` itself belongs to the phase that owns `d/**`
            # (`mkdir -p sdlc/2`), but only for that exact glob, never a parent such as `sdlc`.
            if glob_match(g, rel) or g == rel.rstrip("/") + "/**":
                spec = len(re.split(r"[*?\[]", g, maxsplit=1)[0])
                if spec > best:
                    best, owners = spec, [pid]
                elif spec == best and pid not in owners:
                    owners.append(pid)
    return sorted(owners)


def v1_paths_doc():
    """This path map in v1's phase-paths.yaml shape, for the ported validators.
    governed_root is "" because the product repo IS the governed root in v2."""
    return {
        "version": 1,
        "governed_root": "",
        "protected_always": [p for p, _k, _w in PROTECTED_ALWAYS],
        "protected_exceptions": list(PROTECTED_EXCEPTIONS),
        "protected_external": [p for p, _k, _w in PROTECTED_EXTERNAL],
        "always_allow": list(ALWAYS_ALLOW),
        "phases": [{"id": pid, "label": label, "name": name, "allow": list(pats)}
                   for pid, label, name, pats in PHASES],
    }


def protected_anchors(session_root=None):
    """Absolute paths a link must not point at or above (pretool link check)."""
    out = [_expand(p).rstrip("/*") for p, _k, _w in PROTECTED_EXTERNAL]
    if session_root:
        r = os.path.realpath(session_root)
        out += [os.path.join(r, ".sdlc"), os.path.join(r, ".claude")]
    return [os.path.normpath(p) for p in out]
