"""Pluggable telemetry ingest adapters."""

from mtawaf.adapters.envoy_jsonl import load_jsonl_events, parse_envoy_record
from mtawaf.adapters.victorialogs import VictoriaLogsClient, fetch_victorialogs_events

__all__ = [
    "VictoriaLogsClient",
    "fetch_victorialogs_events",
    "load_jsonl_events",
    "parse_envoy_record",
]
