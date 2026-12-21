"""The gate's calendar day, for waiver expiries, the waiver warnings and 0.10's install day.

In a test fixture's gate copy only (tests/lib/_testguard.py present; managed/install.sh refuses to install a gate
that has one), MOADIX_FIXTURE_TODAY=YYYY-MM-DD fixes the day, so a suite that compares dates with today gives the
same answer when its run crosses midnight. An installed gate always reads the system clock.
"""
import datetime
import os

GATE_DIR = os.path.dirname(os.path.realpath(__file__))
FIXTURE = os.path.exists(os.path.join(GATE_DIR, "_testguard.py"))


def today():
    if FIXTURE:
        fixed = os.environ.get("MOADIX_FIXTURE_TODAY")
        if fixed:
            return datetime.date(*(int(x) for x in fixed.split("-")))
    return datetime.date.today()


def today_iso():
    return today().isoformat()
