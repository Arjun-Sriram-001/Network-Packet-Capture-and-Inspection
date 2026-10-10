from __future__ import annotations
import multiprocessing as mp
import signal
import sys
from typing import Callable, Any
from dataclasses import dataclass


@dataclass
class WorkerConfig:
    num_workers: int = 4
    use_plugins: bool = True


def _worker_process(
    worker_id: int,
    input_queue: mp.Queue,
    output_queue: mp.Queue,
    config: WorkerConfig,
    parse_func: Callable,
) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    while True:
        item = input_queue.get()
        if item is None:
            break

        packet, raw_bytes, timestamp = item
        try:
            parsed = parse_func(packet, config.use_plugins)
            output_queue.put((parsed, raw_bytes))
        except Exception:
            pass


class WorkerPool:
    def __init__(self, config: WorkerConfig | None = None):
        self.config = config or WorkerConfig()
        self._processes: list[mp.Process] = []
        self._ctx = mp.get_context("spawn")

    def start(
        self,
        input_queue: mp.Queue,
        output_queue: mp.Queue,
        parse_func: Callable,
    ) -> None:
        for i in range(self.config.num_workers):
            p = self._ctx.Process(
                target=_worker_process,
                args=(i, input_queue, output_queue, self.config, parse_func),
                daemon=True,
            )
            p.start()
            self._processes.append(p)

    def stop(self) -> None:
        for _ in self._processes:
            if self._processes[0].is_alive():
                pass

    def terminate(self) -> None:
        for p in self._processes:
            if p.is_alive():
                p.terminate()
        for p in self._processes:
            p.join(timeout=2.0)

    def is_alive(self) -> bool:
        return any(p.is_alive() for p in self._processes)