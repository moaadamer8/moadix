"""PreToolUse: invariants 1, 3, 4 and 6 (DESIGN.md section 2).

 1. No write to .sdlc/ through the agent's tools (the sandbox covers the
    processes it runs; the signed ledger covers Docker/Playwright).
 3. The agent has no command that changes phase state: it cannot run the
    checker or the gate's entry points, or touch the Keychain.
 4. sudo, plugin install/enable/disable, `claude mcp add`, nested `claude`,
    scheduled tasks, cross-session messages, and edits to settings, plugin
    and managed paths are denied.
 5. Skill and MCP calls must be in the current phase's manifest (gate/manifest.py).
 6. Writes inside a product repo must fall in the current phase's path map.
 Main-branch guard (gate/mainguard.py, every repository): no push to main, no PR
 merge, no Vercel production deploy (operator decision 4 after 0.4.0).
 Verifiers (increment 4, gate/verify.py): an Agent call that launches a MOADIX
 verifier gets the gate's brief in place of the builder's prompt (updatedInput),
 or is refused when the gate did not schedule it; a verifier's own tool calls
 are held to its tool set (read-only Bash, writes only to its evidence
 directory, no Agent, MCP or network tools); a subagent in a product cannot
 start agents.

Returns a deny dict or None (no opinion: normal permission flow continues).
Any internal error is a deny (fail closed).
"""
import os
import re

from . import autoval, bashcls, mainguard, manifest, pathmap, state, verify

TURN_TOOLS = {"CronCreate", "CronDelete", "ScheduleWakeup", "SendMessage", "ListAgents", "RemoteTrigger"}
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
GATE_NAMES = re.compile(r"moadix-checker|moadix-signer|gate/hook\.py|gate\.(?:opcmd|state|pretool)|MOADIX_HOME|ClaudeCode/moadix")
# Protected words for commands the gate cannot see into, each with its class
# (v1 defect: one reason text for every class). The repo name "moadix" is no
# longer one of them: it matched this repository's own path, and the gate's
# home is covered by "ClaudeCode" and the plugin cache by ".claude".
PROTECTED_WORDS = [
    (re.compile(r"\.sdlc"), "MOADIX gate state (.sdlc/)"),
    (re.compile(r"\.claude|settings(?:\.local)?\.json|\.mcp\.json"), "Claude Code configuration"),
    (re.compile(r"Keychains"), "the Keychain databases"),
    (re.compile(r"ClaudeCode"), "the managed policy and MOADIX's root-owned home"),
]
# A link whose source is one of these is a second path to protected bytes.
LINK_PROTECTED = {"gate-state", "cc-config", "managed", "keychain", "shell-rc", "secret", "bmad"}
SECURITY_SUBS = re.compile(r"^(add|delete|set|import|export|dump|unlock|lock|create|default|list-keychains|login-keychain|"
                           r"find-generic-password|find-internet-password|find-key|authorizationdb|execute-with-privileges)")
TRANSCRIPTS = os.path.join(pathmap.HOME, ".claude", "projects")


def deny(reason):
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "MOADIX: " + reason}}


def allow(reason, updated_input=None):
    out = {"hookEventName": "PreToolUse", "permissionDecision": "allow", "permissionDecisionReason": "MOADIX: " + reason}
    if updated_input is not None:
        out["updatedInput"] = updated_input
    return {"hookSpecificOutput": out}


def _phase_for(root, cache):
    """(current phase id, problems, phase table in force, active feature) for a product."""
    if root not in cache:
        st, problems = state.current_state(root)
        cache[root] = (st["current_phase_id"], problems, state.scope_table(st), st.get("feature"),
                       tuple(st.get("_follow_ups") or ()), bool(st.get("_last_release")))
    return cache[root]


def check_path(path, cwd, cache):
    """None if writing `path` is allowed, else the reason.

    The phase path map (invariant 6) is applied to the SESSION's product (the
    product holding the hook's cwd). In a different product, typically a
    scratch `git clone` of this one, which carries the tracked .sdlc/ and cannot
    be told apart from the original, only .sdlc/ and the protected classes are
    enforced, as v1 enforced nothing outside its one governed root. When the
    session is in no product, every product gets its full path map."""
    ab = pathmap.resolve(path, cwd)
    from . import secscan
    sb = os.path.realpath(secscan.scan_base())
    if ab == sb or ab.startswith(sb + os.sep):
        # A gate-scheduled Claude Security scan clone: only the scan session itself (its cwd
        # is inside that clone) writes there; the builder cannot touch an in-progress scan.
        mine = os.path.realpath(cwd)
        rest = os.path.relpath(ab, sb).split(os.sep)
        own = os.path.join(sb, *rest[:2]) if len(rest) >= 2 else None
        if not own or not (mine == own or mine.startswith(own + os.sep)):
            return "that is a gate-scheduled Claude Security scan directory; only the scan itself writes there"
        return None
    probe = ab if os.path.isdir(ab) else os.path.dirname(ab)
    root = state.find_root(probe) or state.find_root(cwd)
    if root and not (ab == os.path.realpath(root) or ab.startswith(os.path.realpath(root) + os.sep)):
        root = state.find_root(probe)
    session = cache.get("_session")
    foreign = bool(root and session and os.path.realpath(root) != os.path.realpath(session))
    phase_id, table, feature, follow, operate = None, None, None, (), False
    if root and not foreign:
        phase_id, problems, table, feature, follow, operate = _phase_for(root, cache)
        if problems:
            return "gate state failed its integrity check, so writes in %s are refused until STATUS is clean (%s)" % (
                root, "; ".join(problems))
    d = pathmap.classify(ab, root, phase_id, foreign=foreign, phases=table, feature=feature, follow_ups=follow,
                         operate=operate)
    return None if d.allow else d.reason


def _docker_mounts(toks):
    """Host paths in `docker run/create -v SRC:DST` and `--mount ...source=SRC`."""
    out = []
    for j, t in enumerate(toks):
        val = None
        if t in ("-v", "--volume", "--mount") and j + 1 < len(toks):
            val = toks[j + 1]
        elif t.startswith("--volume=") or t.startswith("--mount=") or (t.startswith("-v") and len(t) > 2):
            val = t.split("=", 1)[1] if "=" in t[:9] else t[2:]
        if not val:
            continue
        m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", val)
        src = m.group(1) if m else val.split(":", 1)[0]
        src = re.sub(r"^(?:\$PWD|\$\{PWD\}|\$\(pwd\)|`pwd`)", ".", src)
        if src.startswith(("/", "~", ".")):
            out.append(src)
    return out


def _link_reason(src_abs, session_root):
    """Reason if a link (symbolic or hard) to src_abs must be refused."""
    probe = src_abs if os.path.isdir(src_abs) else os.path.dirname(src_abs)
    d = pathmap.classify(src_abs, state.find_root(probe) or session_root, 0)
    if d.klass in LINK_PROTECTED:
        return "a link to %s would be a second path to protected bytes: %s" % (src_abs, d.reason)
    for prot in pathmap.protected_anchors(session_root):
        if prot == src_abs or prot.startswith(src_abs.rstrip("/") + "/"):
            return "a link to %s would be a second path into %s" % (src_abs, prot)
    return None


FIND_PATTERN_FLAGS = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename", "--include", "--exclude",
                      "--glob", "-g"}


def _names_read_protected(a, cwd):
    """0.7.3 (item 4): a command that names a file the agent may never read is refused, whatever its verb
    (the sandbox's denyRead stops the read itself; this names the rule). A find/grep pattern is not a file."""
    words = a.get("words") or []
    for j, t in enumerate(words):
        if j and words[j - 1] in FIND_PATTERN_FLAGS:
            continue
        t = bashcls.expand_vars(t, a.get("resolved") or {})
        for cand in ([t.split("=", 1)[1]] if t.startswith("-") and "=" in t else [t]):
            if not cand or cand.startswith("-") or bashcls.COMPUTED.search(cand) or any(c.isspace() for c in cand):
                continue
            why = pathmap.read_protected(cand, os.path.realpath(cwd) if cwd else None)
            if why:
                return "the command names a file the agent may never read: %s" % why
    return None


def check_bash(cmd, cwd, cache):
    a = bashcls.analyse(cmd, os.path.realpath(cwd) if cwd else None)
    cache["_bash"] = a  # 0.9.17: decide() logs the writes of an allowed command (gate/writelog.py)
    verbs = [v.rsplit("/", 1)[-1] for v in a["verbs"]]
    if {"sudo", "doas", "su"} & set(verbs) or re.search(r"(^|[\s;&|(])sudo\s", cmd):
        return "sudo is denied (invariant 4)"
    if "claude" in verbs or re.search(r"@anthropic-ai/claude-code|(^|[\s;&|(/])claude\s+(plugin|mcp|-p|--print|--resume|-c)\b", cmd):
        return "nested claude sessions and claude plugin/mcp commands are denied (invariant 4)"
    # 0.7.1 (task-tracker MF-8): the gate's names are looked for where they can RUN. When nothing in
    # the command is opaque, that is the command text minus heredoc bodies (data) and minus the
    # arguments of commands that only read them (`grep <gate name> notes.md`). When anything is
    # opaque (an interpreter fed a heredoc, a substitution that is not read-only), the whole text.
    if GATE_NAMES.search(cmd if a["opaque"] else "\n".join(a["exec_text"])):
        return "the agent has no command that changes gate state; operator commands are typed in chat (invariant 3)"
    why = _names_read_protected(a, cwd)
    if why:
        return why
    if a.get("subst_denied"):
        # 0.7.2: a substitution never reads what the sandbox's denyRead, the managed Read() rules or the
        # path map's secret classes protect. Stricter than a top-level read, which only the sandbox stops.
        return "a command substitution reads %s; read-protected paths are never read inside $(...)" % (
            a["subst_denied"][0])
    why = mainguard.check(cmd, cwd)  # main-branch and production guard, every repository (fails closed)
    if why:
        return why
    if "security" in verbs:
        toks = a["words"]
        for j, t in enumerate(toks):
            if t.rsplit("/", 1)[-1] == "security" and j + 1 < len(toks) and SECURITY_SUBS.match(toks[j + 1]):
                return "Keychain commands are denied: the Keychain holds MOADIX's approval secrets (invariant 3)"
    from . import stack  # 0.9.17 (GF-10, answer 4): with `stack:` adopted, no side door to the live stack's secrets
    why = stack.side_door(a, cwd, cmd)
    if why:
        return why
    from . import destroy  # 0.11 (item 1, F1, F6): no destroying a live stack, no Docker path past the sandbox
    why = destroy.check(a, cwd, cmd)
    if why:
        return why
    if a["opaque"]:
        for rx, what in PROTECTED_WORDS:
            if rx.search(cmd):
                return "this command runs code the gate cannot see into (%s) and names %s; write it as plain " \
                       "commands" % (a["opaque_why"], what)
    if "docker" in verbs or "podman" in verbs:
        for src in _docker_mounts(a["words"]):
            ab = pathmap.resolve(src, cwd)
            root = state.find_root(ab if os.path.isdir(ab) else os.path.dirname(ab)) or state.find_root(cwd)
            sensitive = [pathmap.HOME, "/", os.path.join(pathmap.HOME, ".claude")]
            if root:
                sensitive += [os.path.realpath(root), os.path.join(os.path.realpath(root), ".sdlc")]
            if ab in sensitive or os.path.basename(ab) in (".sdlc", ".claude") or \
                    any(s.startswith(ab.rstrip("/") + "/") for s in sensitive if s != "/") or ab == "/":
                return "docker mount of %s would expose gate state or settings to the container; mount a subdirectory" % src
    session_root = state.find_root(cwd)
    if a["computed"] and session_root:
        return "%s, so the gate cannot tell which path it writes; name the path literally" % a["computed_why"]
    # Links: refuse a link whose source is protected, and follow links created
    # earlier in this same command (the increment-1 one-liner gap).
    made = []
    for src, link, lcwd, symbolic in a["links"]:
        if bashcls.COMPUTED.search(src) or (lcwd is None and not os.path.isabs(os.path.expanduser(src))):
            if session_root:
                return "the link source %r is only known at run time; name it literally" % src
            continue
        link_abs = pathmap.resolve(link, lcwd)
        base = os.path.dirname(link_abs) if symbolic else (lcwd or "/")
        src_abs = os.path.realpath(os.path.normpath(os.path.join(base, os.path.expanduser(src))))
        why = _link_reason(src_abs, session_root)
        if why:
            return why
        made.append((link_abs, src_abs))
    for t, wcwd in a["writes"]:
        why = check_path(t, wcwd, cache)
        if why:
            return why
        ab = pathmap.resolve(t, wcwd)
        for link_abs, src_abs in made:
            if ab == link_abs or ab.startswith(link_abs + "/"):
                why = check_path(src_abs + ab[len(link_abs):], wcwd, cache)
                if why:
                    return why
    for repo, _gcwd, sub in a["git"]:
        if repo is None:
            if session_root:
                return "git %s acts on a repository that is only known at run time" % sub
            continue
        prod = state.find_root(repo)
        if prod and session_root and os.path.realpath(prod) == os.path.realpath(session_root):
            return ("git %s rewrites tracked files across this product's work tree, including .sdlc/ (MOADIX gate "
                    "state, which only the gate's hooks write); name the paths (git checkout -- <path>) or use a "
                    "scratch copy" % sub)
    return None


def decide(hook_input):
    tool = hook_input.get("tool_name") or ""
    ti = hook_input.get("tool_input") or {}
    cwd = hook_input.get("cwd") or os.getcwd()
    cache = {"_session": state.find_root(cwd)}
    if tool in TURN_TOOLS:
        return deny("%s is denied: the agent cannot schedule turns or message other sessions (invariant 4)" % tool)
    agent_id = hook_input.get("agent_id")
    if verify.is_probe(hook_input.get("agent_type")):
        r = verify.probe_restrict(tool, ti, hook_input.get("agent_type"), agent_id)
        return deny(r[1]) if r[0] == "deny" else allow(r[1])
    vrole = verify.role_of_agent_type(hook_input.get("agent_type"))
    if vrole:
        r = verify.restrict(tool, ti, cwd, vrole)
        if r and r[0] == "deny":
            return deny(r[1] + " (verifier %s)" % vrole)
        if r and r[0] == "allow":
            return allow(r[1])
    if tool in verify.AGENT_TOOLS:
        if agent_id and cache["_session"]:
            return deny("a subagent cannot start agents in a MOADIX product (spawn depth is capped at 1)")
        r = verify.on_agent_launch(ti, cwd)
        if r and r[0] == "deny":
            return deny(r[1])
        if r and r[0] == "replace":
            return allow("verifier launched with the gate's brief in place of the given prompt", r[1])
    if tool.startswith("mcp__"):
        why = verify.playwright_refusal(tool)  # 0.11 (F10): every session, not only a product's
        if why:
            return deny(why)
    if tool in manifest.SKILL_TOOLS or tool.startswith("mcp__"):
        session = cache["_session"]
        if session:
            st, problems = state.current_state(session)
            why = manifest.check(tool, ti, None if problems else st["current_phase"])
            if why:
                return deny(why + " (invariant 5)")
    if tool in WRITE_TOOLS:
        p = ti.get(WRITE_TOOLS[tool])
        if not p:
            return deny("%s without a path" % tool)
        why = check_path(p, cwd, cache)
        if why:
            return deny(why)
        if cache["_session"]:  # 0.9.17 (GF-10, answer 3): the write log CLEAN reads
            from . import writelog
            writelog.intent(cache["_session"], [pathmap.resolve(p, cwd)], tool, hook_input, parents=True)
        return None
    if tool in READ_TOOLS:
        p = ti.get(READ_TOOLS[tool])
        if p and pathmap.resolve(p, cwd).startswith(TRANSCRIPTS):
            return deny("session transcripts are not readable by the agent")
        why = pathmap.read_protected(p, cwd) if p else None
        if why:  # 0.7.3 (item 4): the managed Read() rules and the sandbox's denyRead say the same
            return deny("%s; it is never readable by the agent" % why)
        return None
    if tool == "Bash":
        why = check_bash(ti.get("command") or "", cwd, cache)
        if why:
            return deny(why)
        a = cache.get("_bash") or {}
        if cache["_session"] and a.get("writes"):  # 0.9.17 (GF-10, answer 3): the write log CLEAN reads
            from . import writelog
            writelog.intent(cache["_session"], [pathmap.resolve(t, w) for t, w in a["writes"]], tool, hook_input)
        return None
    from . import clean, stack
    args = stack.command_args(tool, ti, "stack")
    if args is not None:  # 0.9.17 (GF-10): the gate runs the adopted stack command, with no operator code
        why = stack.start(cwd, args)
        return deny(why) if why else None
    args = stack.command_args(tool, ti, "clean")
    if args is not None:  # 0.9.17 (GF-10, answer 3): the agent's own files and edits, removed or restored
        why = clean.run(cwd, args)
        return deny(why) if why else None
    from . import testrun
    if testrun.is_run_tests(tool, ti):  # 0.9.9 (row 9; MF-38, MF-39, MF-40): the gate runs the tests, confined
        why = testrun.start(cwd)
        return deny(why) if why else None
    if autoval.is_request_review(tool, ti):
        why = autoval.phase_arg_refusal(cwd, tool, ti)  # 0.9.8 (task-tracker MF-72, MF-35)
        if why:
            return deny(why)
        why = autoval.preflight_refusal(cwd)  # 0.9.5 (task-tracker SI-4, MF-41)
        if why:
            return deny(why)
        autoval.on_request_review(cwd)  # ruling 2 (+ phase 9's Claude Security scan); changes no phase state
    return None
