from __future__ import annotations
import multiprocessing as mp
import signal
import time
from typing import Callable, Optional
from dataclasses import dataclass

from packetpilot.core.queue_manager import QueueManager, QueueConfig
from packetpilot.core.worker_pool import WorkerPool, WorkerConfig
from packetpilot.models import PacketInfo


@dataclass
class PipelineConfig:
    num_workers: int = 4
    queue_size: int = 10000
    use_plugins: bool = True


class Pipeline:
    def __init__(
        self,
        config: PipelineConfig | None = None,
        parse_func: Optional[Callable] = None,
    ):
        self.config = config or PipelineConfig()
        self.parse_func = parse_func

        queue_config = QueueConfig(maxsize=self.config.queue_size)
        self.queue_manager = QueueManager(queue_config)

        worker_config = WorkerConfig(
            num_workers=self.config.num_workers,
            use_plugins=self.config.use_plugins,
        )
        self.worker_pool = WorkerPool(worker_config)

        self._running = False
        self._input_queue: mp.Queue | None = None
        self._output_queue: mp.Queue | None = None

    def start(self) -> tuple[mp.Queue, mp.Queue]:
        self._input_queue, self._output_queue = self.queue_manager.create_queues()

        if self.parse_func:
            self.worker_pool.start(
                self._input_queue,
                self._output_queue,
                self.parse_func,
            )

        self._running = True
        return self._input_queue, self._output_queue

    def stop(self) -> None:
        self._running = False
        self.worker_pool.terminate()
        self.queue_manager.close()
        self.queue_manager.join_threads()

    def put_packet(self, packet, raw_bytes: bytes, timestamp: float) -> bool:
        if not self._running or self._input_queue is None:
            return False
        try:
            self._input_queue.put((packet, raw_bytes, timestamp), timeout=1.0)
            return True
        except Exception:
            return False

    def get_parsed(self, timeout: float = 1.0) -> tuple[PacketInfo, bytes] | None:
        if self._output_queue is None:
            return None
        try:
            return self._output_queue.get(timeout=timeout)
        except Exception:
            return None

    @property
    def running(self) -> bool:
        return self._running