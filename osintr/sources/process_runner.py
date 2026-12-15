"""Subprocess adapter with bounded lifetime and POSIX process groups."""

from __future__ import annotations

import ipaddress
import os
import signal
import atexit
import subprocess  # nosec B404
import threading
import time
from os import PathLike
from typing import Callable, Mapping, Sequence

from ..ports.processes import ProcessResult


def _is_ipv6_token(token: str) -> bool:
    """True se il token e' un indirizzo IPv6, con o senza parentesi quadre."""
    candidate = token.strip().strip("[]")
    try:
        return isinstance(ipaddress.ip_address(candidate), ipaddress.IPv6Address)
    except ValueError:
        return False


def sanitized_subprocess_env() -> dict[str, str]:
    """Copia dell'ambiente per i sottoprocessi (holehe, socialscan, ...).

    httpx 0.29 non sa parsare indirizzi IPv6 nudi in NO_PROXY (``::1``,
    ``[::1]``, ``fd8b:...::1``: ``InvalidURL`` / ``ValueError`` su
    ``invalid literal for int(): ':1]'``) e il tool va in crash
    all'avvio. Si rimuovono da NO_PROXY/no_proxy tutti i token IPv6
    (con o senza parentesi); il resto resta invariato, compresi gli
    ``host:porta``. I tool lanciati non si collegano a quegli indirizzi,
    quindi toglierli non cambia il loro comportamento di rete.
    """
    env = dict(os.environ)
    for key in ("NO_PROXY", "no_proxy"):
        value = env.get(key)
        if not value:
            continue
        kept = [
            token.strip()
            for token in value.split(",")
            if token.strip() and not _is_ipv6_token(token)
        ]
        if kept:
            env[key] = ",".join(kept)
        else:
            env.pop(key, None)
    return env


_ACTIVE: set[subprocess.Popen[str]] = set()

def _terminate_active() -> None:
    for proc in list(_ACTIVE):
        if proc.poll() is None:
            SubprocessRunner._terminate_group(proc, 2.0)
    _ACTIVE.clear()

atexit.register(_terminate_active)


class SubprocessRunner:
    """Run commands and reap the parent after terminating its process group."""

    def __init__(
        self,
        *,
        termination_grace: float = 5.0,
        heartbeat_interval: float = 15.0,
        heartbeat: Callable[[str], None] | None = None,
    ) -> None:
        if termination_grace <= 0 or heartbeat_interval <= 0:
            raise ValueError("intervalli processo non validi")
        self.termination_grace = termination_grace
        self.heartbeat_interval = heartbeat_interval
        self.heartbeat = heartbeat

    @staticmethod
    def _command(command: Sequence[str | PathLike[str]]) -> tuple[str, ...]:
        values = tuple(os.fspath(item) for item in command)
        if not values or any(not item for item in values):
            raise ValueError("comando vuoto")
        return values

    @staticmethod
    def _terminate_group(proc: subprocess.Popen[str], grace: float) -> None:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.communicate(timeout=grace)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                try:
                    os.killpg(proc.pid, 0)
                except ProcessLookupError:
                    return
                time.sleep(0.01)
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return
        proc.kill()
        proc.communicate()

    def run(
        self,
        command: Sequence[str | PathLike[str]],
        *,
        timeout: float,
        label: str = "",
        cwd: str | PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        if timeout <= 0:
            raise ValueError("timeout non valido")
        values = self._command(command)
        try:
            if os.name == "posix":
                proc = subprocess.Popen[str](
                    values,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    cwd=cwd,
                    env=env,
                    start_new_session=True,
                )
            else:
                proc = subprocess.Popen[str](
                    values,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    cwd=cwd,
                    env=env,
                )
        except OSError as exc:
            return ProcessResult(values, None, error=f"{type(exc).__name__}: {exc}")

        _ACTIVE.add(proc)
        stop = threading.Event()

        def beat() -> None:
            elapsed = 0.0
            while not stop.wait(self.heartbeat_interval):
                if proc.poll() is not None:
                    return
                elapsed += self.heartbeat_interval
                if self.heartbeat is not None:
                    self.heartbeat(
                        f"{label or values[0]} ancora in corso "
                        f"({int(elapsed // 60)}m{int(elapsed % 60)}s trascorsi)"
                    )

        heartbeat_thread = threading.Thread(target=beat, daemon=True)
        heartbeat_thread.start()
        try:
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                return ProcessResult(values, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                self._terminate_group(
                    proc, min(self.termination_grace, max(1.0, timeout))
                )
                stdout, stderr = proc.communicate()
                return ProcessResult(
                    values,
                    proc.returncode,
                    stdout,
                    stderr,
                    timed_out=True,
                )
        finally:
            stop.set()
            heartbeat_thread.join(timeout=1.0)
            _ACTIVE.discard(proc)


__all__ = ["SubprocessRunner", "_terminate_active"]
