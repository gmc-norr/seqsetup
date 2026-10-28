"""Stop the previous test application's background worker before a reload."""

import sys


def stop_app_scheduler():
    module = sys.modules.get("seqsetup.app")
    scheduler = getattr(module, "_scheduler", None)
    if scheduler is not None:
        scheduler.stop()
