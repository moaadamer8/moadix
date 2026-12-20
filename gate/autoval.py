"""The gate runs the current phase's validators itself (ruling 2, increment 3).

Two triggers, both gate-side (the agent cannot start a worker or write the cache):
  Stop hook       `hook.py stop`: every time the agent's turn ends in a product,
                  if the current phase has no fresh result and the tree is clean.
  request-review  the agent's /moadix:request-review call (PreToolUse sees the
                  Skill / SlashCommand tool call and starts the run before it
                  is allowed through).

Neither ever blocks or answers: a missing result makes APPROVE refuse, which is
the fail-closed side. The worker (gate/validate.py) writes .sdlc/cache/, keyed
by commit; APPROVE reads it and records the digest of the file it relied on.
"""
import re

from . import state, validation

REQUEST_REVIEW = re.compile(r"^/?(?:moadix:)?request-review\b")


def trigger(cwd):
    """(started, detail) for the product holding cwd; (False, reason) otherwise. Never raises."""
    try:
        root = state.find_root(cwd)
        if not root:
            return False, "not in a MOADIX product"
        st, problems = state.current_state(root)
        if problems:
            return False, "gate state failed its integrity check"
        from . import auto  # 0.9.0: a phase a ruling retires collapses, a clean one with a fresh result closes
        if auto.advance(root):
            st, problems = state.current_state(root)
            if problems:
                return False, "gate state failed its integrity check"
        from . import bmadcore
        bmadcore.ensure(root)  # increment 6: BMad core's scripts in _bmad/ (gitignored: never dirties the tree)
        from . import contract
        contract.write_skeleton(root, st)  # increment 7: the pre-filled COVERAGE.md skeleton in .sdlc/coverage/
        started, status, detail = validation.ensure(root, st)
        return started, "%s: %s" % (status, detail)
    except Exception as e:  # never block the agent's turn from ending
        return False, "error: %r" % (e,)


def on_stop(hook_input):
    """0.10 (item 5): the validators start as before; then, while work is left, the first stop of a turn is blocked
    (the reason names the work); the second is always allowed, so a wrong computation never traps the session. An
    allowed stop with open items shows the operator the DECIDE message. Returns the hook's answer, or None."""
    trigger(hook_input.get("cwd"))
    root = state.find_root(hook_input.get("cwd"))
    if not root:
        return None
    from . import inbox, metrics
    st, problems = state.current_state(root)
    if problems:
        return None
    left = inbox.work_left(root, st)
    second = bool(hook_input.get("stop_hook_active"))
    block = bool(left) and not second
    metrics.note_stop(root, "block" if block else "allow", left, second)
    if block:
        return {"decision": "block", "reason": "MOADIX: work is left, so do not stop yet: %s. File what needs the "
                "operator as an inbox item, take its strict option and continue; stop only when no work is left." %
                left}
    msg = inbox.decide_message(root, st)
    return {"systemMessage": msg} if msg else None


def on_request_review(cwd):
    """request-review: the validators (as on Stop) and, in phase 9 only, the Claude Security
    scan for HEAD (gate/secscan.py). Never on the Stop hook: a scan costs real time and
    tokens, so it starts only when the agent says the phase is ready. Never raises."""
    started, detail = trigger(cwd)
    try:
        root = state.find_root(cwd)
        if root:
            st, problems = state.current_state(root)
            if not problems and st.get("current_phase") == "9":
                from . import secscan
                detail += "; claude-security: " + secscan.schedule(root, st)
    except Exception as e:
        detail += "; claude-security: not started (%r)" % (e,)
    return started, detail


def preflight_refusal(cwd):
    """0.9.5 (task-tracker SI-4, MF-41): the deny reason for /moadix:request-review while the phase's preflight has a
    FAIL line (gate/preflight.py), else None. Never raises: when the gate cannot tell, the call goes through and the
    validators and APPROVE still judge the phase."""
    try:
        root = state.find_root(cwd)
        if not root:
            return None
        st, problems = state.current_state(root)
        if problems:
            return None
        from . import preflight
        return preflight.refusal(root, st, st["current_phase"], "/moadix:request-review")
    except Exception:  # noqa: BLE001
        return None


def phase_arg_refusal(cwd, tool, tool_input):
    """0.9.8 (task-tracker MF-72, MF-35): the deny reason for a /moadix:request-review call whose phase argument is
    missing or is not the gate's current phase, else None. The command puts its argument into the operator's
    `APPROVE <phase> <code>` line, so an empty or descriptive argument gave an unusable line. Never raises: when the
    gate cannot tell, the call goes through."""
    try:
        root = state.find_root(cwd)
        if not root:
            return None
        st, problems = state.current_state(root)
        if problems or not st.get("current_phase"):
            return None
        cur = str(st["current_phase"])
        if tool == "Skill":
            arg = str((tool_input or {}).get("args") or "").strip()
        else:
            arg = REQUEST_REVIEW.sub("", str((tool_input or {}).get("command") or "").strip(), count=1).strip()
        if arg == cur:
            return None
        return ("/moadix:request-review takes the gate's current phase as its only argument, and its message gives the "
                "operator `APPROVE <phase> <code>` with it. %s. Call /moadix:request-review %s. If you changed the "
                "phase's documents since the gap critic last ran, launch moadix:gap-critic first: request-review starts "
                "the gate's validators, not the critic." % (
                    "It was called with no argument" if not arg else "It was called with %r" % arg[:80], cur))
    except Exception:  # noqa: BLE001
        return None


def is_request_review(tool, tool_input):
    if tool == "Skill":
        return bool(REQUEST_REVIEW.match(str((tool_input or {}).get("skill") or "")))
    if tool == "SlashCommand":
        return bool(REQUEST_REVIEW.match(str((tool_input or {}).get("command") or "")))
    return False
