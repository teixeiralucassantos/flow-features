"""flow-features: statistical feature extraction from network packet streams.

Groups packets into bidirectional flows and derives the volume, timing and TCP
flag statistics commonly used for traffic classification and anomaly detection.
Pure standard library; accepts packets from any capture source.
"""

from .flow import Flow, FlowTracker, extract_features
from .models import TCP_FLAGS, Direction, FlowKey, Packet
from .statistics import Summary, deltas, percentile, summarize

__version__ = "0.1.0"

__all__ = [
    "Direction",
    "Flow",
    "FlowKey",
    "FlowTracker",
    "Packet",
    "Summary",
    "TCP_FLAGS",
    "deltas",
    "extract_features",
    "percentile",
    "summarize",
]
