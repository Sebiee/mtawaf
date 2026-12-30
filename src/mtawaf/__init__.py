"""mtawaf — More Than A WAF."""

from mtawaf.pipeline import MtawafPipeline
from mtawaf.policy import PolicyConfig
from mtawaf.schema import Decision, DecisionTier, GeoInfo, Reason, RequestEvent

__all__ = [
    "Decision",
    "DecisionTier",
    "GeoInfo",
    "MtawafPipeline",
    "PolicyConfig",
    "Reason",
    "RequestEvent",
    "__version__",
]

from mtawaf._version import __version__
