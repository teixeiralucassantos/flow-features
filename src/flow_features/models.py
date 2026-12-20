"""Core types: a packet observation and the flow key that groups them."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Direction(Enum):
    """Which side of the conversation sent a packet."""

    FORWARD = "forward"   # initiator -> responder
    BACKWARD = "backward"  # responder -> initiator


# TCP flag bit positions, in the order they appear in the header.
TCP_FLAGS: tuple[str, ...] = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")


@dataclass(frozen=True)
class Packet:
    """One observed packet.

    ``timestamp`` is seconds since an arbitrary epoch; only differences matter.
    ``length`` is the payload-bearing size used for the volume statistics.
    """

    timestamp: float
    length: int
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str = "tcp"
    flags: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if self.length < 0:
            raise ValueError(f"packet length cannot be negative: {self.length}")
        if not 0 <= self.source_port <= 65535:
            raise ValueError(f"source port out of range: {self.source_port}")
        if not 0 <= self.destination_port <= 65535:
            raise ValueError(f"destination port out of range: {self.destination_port}")
        unknown = self.flags - set(TCP_FLAGS)
        if unknown:
            raise ValueError(f"unknown TCP flags: {sorted(unknown)}")


@dataclass(frozen=True)
class FlowKey:
    """Canonical five-tuple identifying a bidirectional conversation.

    Both directions of one conversation must map to the same key, so the
    endpoints are stored in a fixed order and the original initiator is kept
    separately to classify packet direction.
    """

    endpoint_a: tuple[str, int]
    endpoint_b: tuple[str, int]
    protocol: str

    @classmethod
    def from_packet(cls, packet: Packet) -> "FlowKey":
        source = (packet.source_ip, packet.source_port)
        destination = (packet.destination_ip, packet.destination_port)
        a, b = sorted((source, destination))
        return cls(endpoint_a=a, endpoint_b=b, protocol=packet.protocol.lower())

    def __str__(self) -> str:
        a_ip, a_port = self.endpoint_a
        b_ip, b_port = self.endpoint_b
        return f"{a_ip}:{a_port}<->{b_ip}:{b_port}/{self.protocol}"
