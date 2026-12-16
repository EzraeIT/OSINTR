"""Subprocess adapter with bounded lifetime and POSIX process groups."""

from __future__ import annotations

import ipaddress
import math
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


_SECRET_ENV_MARKERS = (
    "API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
    "CREDENTIAL", "PRIVATE_KEY", "ACCESS_KEY", "SESSION", "COOKIE",
    "BEARER", "PASSPHRASE",
)
# Variabili che iniettano codice/librerie in un processo figlio: mai
# ereditate da tool esterni/plugin, anche se presenti nella shell utente.
_CODE_INJECTION_ENV = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "PYTHONPATH",
    "PYTHONSTARTUP", "PYTHONHOME", "NODE_OPTIONS", "RUBYOPT", "PERL5OPT",
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "BASH_ENV", "ENV",
    "SSH_AUTH_SOCK", "GPG_AGENT_INFO",
})


def _is_secret_env_name(name: str) -> bool:
    upper = name.upper()
    return (
        upper.startswith("OSINTR_")
        or upper.endswith("_KEY")
        or upper == "KEY"
        or any(marker in upper for marker in _SECRET_ENV_MARKERS)
    )


def sanitized_subprocess_env() -> dict[str, str]:
    """Ambiente per i sottoprocessi (holehe, socialscan, tool esterni).

    I segreti presenti nella shell (chiavi API, token, passphrase di
    backup ``OSINTR_*``) NON vengono ereditati: un tool esterno non deve
    poterli leggere o esfiltrarli. Idem per le variabili di iniezione
    codice/librerie (LD_PRELOAD, PYTHONPATH, ...). Restano PATH, HOME,
    proxy e locale, che i tool usano per funzionare.

    httpx 0.29 non sa parsare indirizzi IPv6 nudi in NO_PROXY (``::1``,
    ``[::1]``, ``fd8b:...::1``: ``InvalidURL`` / ``ValueError`` su
    ``invalid literal for int(): ':1]'``) e il tool va in crash
    all'avvio. Si rimuovono da NO_PROXY/no_proxy tutti i token IPv6
    (con o senza parentesi); il resto resta invariato, compresi gli
    ``host:porta``. I tool lanciati non si collegano a quegli indirizzi,
    quindi toglierli non cambia il loro comportamento di rete.
    """
    env = {
        name: value
        for name, value in os.environ.items()
        if name.upper() not in _CODE_INJECTION_ENV
        and not _is_secret_env_name(name)
    }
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


_ACTIVE: set[subprocess.Popen[bytes]] = set()
_ACTIVE_LOCK = threading.Lock()
MAX_STREAM_BYTES = 4 * 1024 * 1024

def _terminate_active() -> None:
    with _ACTIVE_LOCK:
        active = list(_ACTIVE)
        _ACTIVE.clear()
    for proc in active:
        if proc.poll() is None:
            SubprocessRunner._terminate_group(proc, 2.0)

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
        if not (math.isfinite(termination_grace) and termination_grace > 0) or not (
            math.isfinite(heartbeat_interval) and heartbeat_interval > 0
        ):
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
    def _terminate_group(proc: subprocess.Popen[bytes], grace: float) -> None:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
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
        proc.wait()

    def run(
        self,
        command: Sequence[str | PathLike[str]],
        *,
        timeout: float,
        label: str = "",
        cwd: str | PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessResult:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout non valido")
        values = self._command(command)
        try:
            if os.name == "posix":
                proc = subprocess.Popen(
                    values,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=dict(env) if env is not None else sanitized_subprocess_env(),
                    start_new_session=True,
                    close_fds=True,
                )
            else:
                proc = subprocess.Popen(
                    values,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=dict(env) if env is not None else sanitized_subprocess_env(),
                    close_fds=True,
                )
        except OSError as exc:
            return ProcessResult(values, None, error=f"{type(exc).__name__}: {exc}")

        with _ACTIVE_LOCK:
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
        buffers: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
        sizes = {"stdout": 0, "stderr": 0}
        buffer_lock = threading.Lock()

        def drain(stream, name: str) -> None:
            # Cap per stream: oltre, drena e scarta (niente memoria
            # illimitata da un tool che stampa senza fine).
            try:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    with buffer_lock:
                        if sizes[name] < MAX_STREAM_BYTES:
                            keep = chunk[: MAX_STREAM_BYTES - sizes[name]]
                            buffers[name].append(keep)
                            sizes[name] += len(keep)
            except (OSError, ValueError):
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass

        drainers = [
            threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
            threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
        ]
        for drainer in drainers:
            drainer.start()
        try:
            timed_out = False
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                self._terminate_group(
                    proc, min(self.termination_grace, max(1.0, timeout))
                )
            for drainer in drainers:
                drainer.join(timeout=2.0)
            with buffer_lock:
                stdout = b"".join(buffers["stdout"]).decode("utf-8", "replace")
                stderr = b"".join(buffers["stderr"]).decode("utf-8", "replace")
            return ProcessResult(
                values, proc.returncode, stdout, stderr, timed_out=timed_out
            )
        finally:
            stop.set()
            heartbeat_thread.join(timeout=1.0)
            with _ACTIVE_LOCK:
                _ACTIVE.discard(proc)


__all__ = ["SubprocessRunner", "_terminate_active"]
