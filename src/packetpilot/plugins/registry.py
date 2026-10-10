from __future__ import annotations
import importlib.metadata
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from packetpilot.plugins.base import ProtocolPlugin


def _get_entry_points(group: str):
    if sys.version_info >= (3, 10):
        eps = importlib.metadata.entry_points()
        return eps.select(group=group)
    else:
        eps = importlib.metadata.entry_points()
        return eps.get(group, [])


class PluginRegistry:
    def __init__(self):
        self._plugins: dict[str, ProtocolPlugin] = {}
        self._loaded = False

    def load(self, enabled_plugins: list[str] | None = None) -> None:
        if self._loaded:
            return

        entry_points = _get_entry_points("packetpilot.parsers")
        for ep in entry_points:
            plugin_class = ep.load()
            plugin = plugin_class()
            if enabled_plugins is None or plugin.name in enabled_plugins:
                self._plugins[plugin.name] = plugin

        self._loaded = True

    def get(self, name: str) -> ProtocolPlugin | None:
        return self._plugins.get(name)

    def all(self) -> list[ProtocolPlugin]:
        return list(self._plugins.values())

    def names(self) -> list[str]:
        return list(self._plugins.keys())

    def find_matching(self, packet: "PacketInfo", raw_bytes: bytes) -> list[ProtocolPlugin]:
        matches = []
        for plugin in self._plugins.values():
            if plugin.can_parse(packet, raw_bytes):
                matches.append(plugin)
        return matches


registry = PluginRegistry()