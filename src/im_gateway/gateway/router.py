"""Rule-based event routing."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from im_gateway.domain.enums import ChannelType
from im_gateway.domain.events import EventEnvelope


@dataclass(frozen=True)
class Route:
    name: str
    handler: str
    channels: tuple[ChannelType, ...] = ()
    event_types: tuple[str, ...] = ()
    sender_allowlist: tuple[str, ...] = ()
    text_pattern: str = ""
    priority: int = 0
    enabled: bool = True
    _regex: re.Pattern[str] | None = field(default=None, init=False, repr=False, compare=False)

    def matches(self, event: EventEnvelope) -> bool:
        if not self.enabled:
            return False
        if self.channels and event.channel not in self.channels:
            return False
        if self.event_types and not any(
            fnmatch.fnmatch(event.event_type, pat) for pat in self.event_types
        ):
            return False
        if self.sender_allowlist and event.sender_id not in self.sender_allowlist:
            return False
        if self.text_pattern:
            if self._regex is None:
                object.__setattr__(self, "_regex", re.compile(self.text_pattern))
            if not self._regex.search(event.text):
                return False
        return True


class Router:
    def __init__(self, routes: list[Route] | None = None) -> None:
        self._routes = sorted(routes or [Route("default", "agent")], key=lambda r: -r.priority)

    def add(self, route: Route) -> None:
        self._routes.append(route)
        self._routes.sort(key=lambda r: -r.priority)

    def resolve(self, event: EventEnvelope) -> Route | None:
        for route in self._routes:
            if route.matches(event):
                return route
        return None
