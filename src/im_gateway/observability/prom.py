"""Prometheus text exposition format (version 0.0.4) renderer."""

from __future__ import annotations

import re
from typing import Iterable, Mapping

from im_gateway.observability.metrics import MetricsRegistry

_NAME_SANITIZE = re.compile(r"[^a-zA-Z0-9_:]")
_LABEL_SANITIZE = re.compile(r"[^a-zA-Z0-9_]")

CONTENT_TYPE_PROMETHEUS = "text/plain; version=0.0.4; charset=utf-8"


def sanitize_metric_name(name: str) -> str:
    name = name.replace(".", "_").replace("-", "_")
    name = _NAME_SANITIZE.sub("_", name)
    if not name or name[0].isdigit():
        name = "_" + name
    return name


def escape_label_value(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(pairs: Mapping[str, str] | None) -> str:
    if not pairs:
        return ""
    inner = ",".join(f'{_LABEL_SANITIZE.sub("_", k)}="{escape_label_value(v)}"' for k, v in sorted(pairs.items()))
    return "{" + inner + "}"


def render_prometheus(
    registry: MetricsRegistry,
    *,
    prefix: str = "imgw",
    extra_gauges: Iterable[tuple[str, float, str, dict[str, str] | None]] = (),
) -> str:
    """Render counters, timers (as histograms), histograms, gauges and extra gauges."""
    lines: list[str] = []
    snap = registry.snapshot()
    p = sanitize_metric_name(prefix)

    for raw_name, values in sorted((snap["counters"] or {}).items()):  # type: ignore[union-attr]
        name = f"{p}_{sanitize_metric_name(raw_name)}_total"
        lines.append(f"# HELP {name} Counter {raw_name}")
        lines.append(f"# TYPE {name} counter")
        for label, val in sorted(values.items()):
            lbls = {"label": label} if label else {}
            lines.append(f"{name}{_labels(lbls)} {val}")

    for raw_name, summary in sorted((snap["timers"] or {}).items()):  # type: ignore[union-attr]
        name = f"{p}_{sanitize_metric_name(raw_name)}_seconds"
        lines.append(f"# HELP {name} Duration summary (p50/p95 in seconds)")
        lines.append(f"# TYPE {name} gauge")
        for key in ("p50", "p95", "max"):
            lines.append(f'{name}{_labels({"quantile": key})} {summary.get(key, 0.0)}')
        count_name = f"{p}_{sanitize_metric_name(raw_name)}_samples_total"
        lines.append(f"{count_name} {summary.get('count', 0)}")

    for raw_name, hs in sorted((snap["histograms"] or {}).items()):  # type: ignore[union-attr]
        name = f"{p}_{sanitize_metric_name(raw_name)}"
        lines.append(f"# HELP {name}_bucket Histogram {raw_name}")
        lines.append(f"# TYPE {name} histogram")
        for b, c in hs["buckets"].items():
            lines.append(f'{name}_bucket{_labels({"le": b})} {c}')
        lines.append(f"{name}_count {hs['count']}")
        lines.append(f"{name}_sum {hs['sum']}")

    for raw_name, val in sorted((snap["gauges"] or {}).items()):  # type: ignore[union-attr]
        name = f"{p}_{sanitize_metric_name(raw_name)}"
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name} {val}")

    for raw_name, val, help_text, lbls in extra_gauges:
        name = f"{p}_{sanitize_metric_name(raw_name)}"
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        lines.append(f"{name}{_labels(lbls)} {val}")

    lines.append("")
    return "\n".join(lines)
