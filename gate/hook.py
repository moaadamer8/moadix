#!/usr/bin/python3
"""MOADIX hook entry point: `hook.py prompt` (UserPromptSubmit), `hook.py pretool`,
`hook.py stop` (Stop: starts the current phase's validators, never blocks),
`hook.py session` (SessionStart: reports plugin drift, never blocks) or
`hook.py posttool` (PostToolUse, 0.9.17: records the bytes after an allowed write, never blocks).

Run by /usr/bin/python3 (SIP-protected), from MOADIX_HOME, the root-owned copy
the installer makes. Exit codes:
  0  normal; JSON on stdout when there is something to say
  1  internal failure -> with onFailure "block" Claude Code blocks the action
PreToolUse fails closed inside the script too (any exception -> deny).
UserPromptSubmit never blocks on purpose (Amendment 1 §2): an exception is
reported to the agent as added context, and nothing is recorded.
"""
import contextlib
import importlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

with contextlib.suppress(ImportError):  # only in test fixtures' gate copies (tests/lib/_testguard.py)
    importlib.import_module("gate._testguard")
from gate import autoval, opcmd, pretool, session  # noqa: E402


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "stop":
        # Never fails: an error allows the stop (fail-open is safe here because a missing validator result makes
        # APPROVE refuse). 0.10 (item 5): it blocks only the first stop of a turn while work is left (gate/autoval.py).
        out = None
        with contextlib.suppress(Exception):
            out = autoval.on_stop(json.load(sys.stdin))
        if out:
            sys.stdout.write(json.dumps(out))
        return 0
    if mode == "session":
        # Never fails the session start: drift is reported, nothing is blocked (ruling 5).
        out = None
        with contextlib.suppress(Exception):
            out = session.handle(json.load(sys.stdin))
        if out:
            sys.stdout.write(json.dumps(out))
        return 0
    if mode == "posttool":
        # 0.9.17 (GF-10, answer 3): logs the bytes after a write the PreToolUse hook allowed (gate/writelog.py).
        # Never answers and never fails: a missing record only makes CLEAN refuse that file.
        with contextlib.suppress(Exception):
            from gate import writelog
            writelog.done(json.load(sys.stdin))
        return 0
    data = json.load(sys.stdin)
    if mode == "pretool":
        try:
            out = pretool.decide(data)
        except Exception as e:  # fail closed
            out = pretool.deny("gate error (%s); the action is refused until this is fixed" % type(e).__name__)
    elif mode == "prompt":
        try:
            out = opcmd.handle(data)
        except Exception as e:
            out = opcmd._ctx("gate error (%s: %s). Nothing was recorded." % (type(e).__name__, e))
            with contextlib.suppress(Exception):  # best effort: the reply above already says nothing was recorded
                opcmd._burn_all(data.get("prompt") or "")
    else:
        sys.stderr.write("usage: hook.py prompt|pretool|posttool|stop|session\n")
        return 1
    if out:
        sys.stdout.write(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
