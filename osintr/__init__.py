"""OSINTR runtime: domain model, ports, adapters, scanners and use cases."""

__version__ = "0.18.11"
VERSION = __version__

__all__ = ["VERSION", "__version__"]


def _install_safe_sleep() -> None:
    """iSH non implementa clock_nanosleep (usata da time.sleep in Python 3.11+):
    il processo muore con SIGSYS. select() con timeout è equivalente e supportato."""
    import os
    import select
    import time

    if os.name != "posix":
        return

    def sleep(seconds: float) -> None:
        if seconds < 0:
            raise ValueError("sleep length must be non-negative")
        if seconds:
            select.select([], [], [], seconds)

    time.sleep = sleep


_install_safe_sleep()
