"""One group (or case) of a suite: said when it starts, and a crash in it is a FAIL of that group, not the suite's end.

The Terminal run of 6ebbeed lost most of corpus, dryrun and tools to one exception each; every round costs the
operator a Terminal run, so the other groups still run and report.
"""
import time
import traceback


def start(what):
    """One line as a case starts, flushed, so a long suite shows what it is doing (tests/run-all.sh repeats it)."""
    print("START %s  %s" % (time.strftime("%H:%M:%S"), what), flush=True)


def run(record, group, fn, *args, stop=()):
    """fn(*args); (True, its result), or (False, None) after recording record(group, name, False, evidence). An
    exception in `stop` (an isolation breach) still ends the suite."""
    start("[%s]" % group)
    try:
        return True, fn(*args)
    except stop:
        raise
    except Exception as e:  # noqa: BLE001 - whatever it is, the next group runs
        record(group, "the group crashed (%s); the rest of it did not run" % type(e).__name__, False,
               "%s: %s\n%s" % (type(e).__name__, e, traceback.format_exc()[-1500:]))
        return False, None
