"""Concorrenza prudente e deterministica (thread pool, ordine stabile).

Usata per provider indipendenti (fonti storiche) e fetch JS: i risultati
tornano nell'ordine degli input, cosi' output e test restano stabili.
Default iSH-safe: pochi worker, mai illimitati.
"""

from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Sequence, TypeVar

T = TypeVar("T")
R = TypeVar("R")

MAX_WORKERS = 16
DEFAULT_WORKERS = 4


def clamp_workers(workers: int | None) -> int:
    # bool e' sottoclasse di int ma non e' un conteggio worker sensato;
    # float NaN/infiniti e stringhe non numeriche ricadono sul default
    # prudente invece di crashare (int(inf) solleva OverflowError).
    if workers is None or isinstance(workers, bool):
        value = DEFAULT_WORKERS
    else:
        try:
            numeric = float(workers)  # type: ignore[arg-type]
        except (TypeError, ValueError, OverflowError):
            numeric = float(DEFAULT_WORKERS)
        value = int(numeric) if math.isfinite(numeric) else DEFAULT_WORKERS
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
    count = min(clamp_workers(workers), len(values)) if values else 1
    if count == 1 or len(values) <= 1:
        return [func(item) for item in values]
    pool = ThreadPoolExecutor(
        max_workers=count, thread_name_prefix="osintr-workers"
    )
    futures = [pool.submit(func, item) for item in values]
    try:
        return [future.result() for future in futures]
    except BaseException:
        # La prima eccezione in ordine di input resta quella rilanciata,
        # ma i lavori non ancora partiti non devono partire dopo che il
        # chiamante ha gia' ricevuto l'errore (effetti/quota a vuoto).
        for future in futures:
            future.cancel()
        raise
    finally:
        # Non aspettare lavori gia' in corso oltre l'errore: sono thread
        # del pool, il processo non resta appeso su un item lento.
        pool.shutdown(wait=False, cancel_futures=True)


__all__ = ["DEFAULT_WORKERS", "MAX_WORKERS", "clamp_workers", "map_ordered"]
