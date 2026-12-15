"""Concorrenza prudente e deterministica (thread pool, ordine stabile).

Usata per provider indipendenti (fonti storiche) e fetch JS: i risultati
tornano nell'ordine degli input, cosi' output e test restano stabili.
Default iSH-safe: pochi worker, mai illimitati.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Sequence, TypeVar

T = TypeVar("T")
R = TypeVar("R")

MAX_WORKERS = 16
DEFAULT_WORKERS = 4


def clamp_workers(workers: int | None) -> int:
    try:
        value = int(workers) if workers is not None else DEFAULT_WORKERS
    except (TypeError, ValueError):
        value = DEFAULT_WORKERS
    return max(1, min(MAX_WORKERS, value))


def map_ordered(
    func: Callable[[T], R],
    items: Sequence[T],
    *,
    workers: int | None = None,
) -> list[R]:
    """Applica ``func`` in parallelo, risultati in ordine di input.

    Le eccezioni NON vengono ingoiate: la prima (in ordine di input)
    viene rilanciata; chi vuole isolamento per item gestisce l'errore
    dentro ``func``.
    """

    values = list(items)
    count = clamp_workers(workers)
    if count == 1 or len(values) <= 1:
        return [func(item) for item in values]
    with ThreadPoolExecutor(
        max_workers=count, thread_name_prefix="osintr-workers"
    ) as pool:
        futures = [pool.submit(func, item) for item in values]
        return [future.result() for future in futures]


__all__ = ["DEFAULT_WORKERS", "MAX_WORKERS", "clamp_workers", "map_ordered"]
