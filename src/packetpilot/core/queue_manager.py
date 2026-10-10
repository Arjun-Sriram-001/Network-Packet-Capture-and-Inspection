from __future__ import annotations
import multiprocessing as mp
from typing import Any, Generic, TypeVar
from dataclasses import dataclass

T = TypeVar("T")


@dataclass
class QueueConfig:
    maxsize: int = 10000
    timeout: float = 1.0


class QueueManager:
    def __init__(self, config: QueueConfig | None = None):
        self.config = config or QueueConfig()
        self._input_queue: mp.Queue | None = None
        self._output_queue: mp.Queue | None = None
        self._ctx = mp.get_context("spawn")

    def create_queues(self) -> tuple[mp.Queue, mp.Queue]:
        self._input_queue = self._ctx.Queue(maxsize=self.config.maxsize)
        self._output_queue = self._ctx.Queue(maxsize=self.config.maxsize)
        return self._input_queue, self._output_queue

    @property
    def input_queue(self) -> mp.Queue:
        if self._input_queue is None:
            raise RuntimeError("Queues not created. Call create_queues() first.")
        return self._input_queue

    @property
    def output_queue(self) -> mp.Queue:
        if self._output_queue is None:
            raise RuntimeError("Queues not created. Call create_queues() first.")
        return self._output_queue

    def close(self) -> None:
        if self._input_queue:
            self._input_queue.close()
        if self._output_queue:
            self._output_queue.close()

    def join_threads(self) -> None:
        if self._input_queue:
            self._input_queue.join_thread()
        if self._output_queue:
            self._output_queue.join_thread()