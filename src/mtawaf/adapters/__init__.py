"""Pluggable telemetry and WAF log ingest adapters."""

from mtawaf.adapters.coraza import CorazaCorrelator, group_coraza_lines, parse_coraza_line
from mtawaf.adapters.envoy_jsonl import load_jsonl_events, parse_envoy_record
from mtawaf.adapters.victorialogs import VictoriaLogsClient, fetch_victorialogs_events

__all__ = [
    "CorazaCorrelator",
    "VictoriaLogsClient",
    "fetch_victorialogs_events",
    "group_coraza_lines",
    "load_jsonl_events",
    "parse_coraza_line",
    "parse_envoy_record",
]
