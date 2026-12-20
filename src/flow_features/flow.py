"""Flow accumulation and feature extraction."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from .models import TCP_FLAGS, Direction, FlowKey, Packet
from .statistics import deltas, percentile, summarize


@dataclass
class Flow:
    """A bidirectional conversation accumulated from packets.

    Packets must be appended in non-decreasing timestamp order; out-of-order
    arrivals are rejected rather than silently producing negative gaps.
    """

    key: FlowKey
    initiator: tuple[str, int]
    forward_timestamps: list[float] = field(default_factory=list)
    forward_lengths: list[int] = field(default_factory=list)
    backward_timestamps: list[float] = field(default_factory=list)
    backward_lengths: list[int] = field(default_factory=list)
    flag_counts: dict[str, int] = field(
        default_factory=lambda: {flag: 0 for flag in TCP_FLAGS}
    )

    @property
    def start(self) -> float:
        stamps = self.forward_timestamps + self.backward_timestamps
        return min(stamps) if stamps else 0.0

    @property
    def end(self) -> float:
        stamps = self.forward_timestamps + self.backward_timestamps
        return max(stamps) if stamps else 0.0

    @property
    def duration(self) -> float:
        """Seconds between the first and last packet; zero for a single packet."""
        return self.end - self.start

    @property
    def packet_count(self) -> int:
        return len(self.forward_lengths) + len(self.backward_lengths)

    @property
    def byte_count(self) -> int:
        return sum(self.forward_lengths) + sum(self.backward_lengths)

    def direction_of(self, packet: Packet) -> Direction:
        """Forward means "sent by whoever opened the conversation"."""
        origin = (packet.source_ip, packet.source_port)
        return Direction.FORWARD if origin == self.initiator else Direction.BACKWARD

    def add(self, packet: Packet) -> None:
        """Append ``packet``, which must not predate the newest one already held."""
        if self.packet_count and packet.timestamp < self.end:
            raise ValueError(
                f"packet at {packet.timestamp} precedes flow end {self.end}; "
                "sort packets by timestamp before accumulating"
            )

        if self.direction_of(packet) is Direction.FORWARD:
            self.forward_timestamps.append(packet.timestamp)
            self.forward_lengths.append(packet.length)
        else:
            self.backward_timestamps.append(packet.timestamp)
            self.backward_lengths.append(packet.length)

        for flag in packet.flags:
            self.flag_counts[flag] += 1

    # -- derived rates ------------------------------------------------------

    def packets_per_second(self) -> float:
        """Zero-duration flows report 0 rather than dividing by zero."""
        return self.packet_count / self.duration if self.duration > 0 else 0.0

    def bytes_per_second(self) -> float:
        return self.byte_count / self.duration if self.duration > 0 else 0.0

    def download_upload_ratio(self) -> float:
        """Backward bytes per forward byte; 0 when nothing was sent forward."""
        forward = sum(self.forward_lengths)
        return sum(self.backward_lengths) / forward if forward else 0.0

    def features(self) -> dict[str, float]:
        """Flat feature vector suitable for a classifier.

        Combines volume, timing and flag statistics for the flow as a whole and
        for each direction separately, since client and server behaviour differ.
        """
        all_lengths = self.forward_lengths + self.backward_lengths
        all_stamps = sorted(self.forward_timestamps + self.backward_timestamps)

        vector: dict[str, float] = {
            "duration": self.duration,
            "packet_count": float(self.packet_count),
            "byte_count": float(self.byte_count),
            "packets_per_second": self.packets_per_second(),
            "bytes_per_second": self.bytes_per_second(),
            "download_upload_ratio": self.download_upload_ratio(),
            "forward_packet_count": float(len(self.forward_lengths)),
            "backward_packet_count": float(len(self.backward_lengths)),
        }

        vector |= summarize(all_lengths).as_dict("length")
        vector |= summarize(self.forward_lengths).as_dict("forward_length")
        vector |= summarize(self.backward_lengths).as_dict("backward_length")
        vector |= summarize(deltas(all_stamps)).as_dict("iat")
        vector |= summarize(deltas(self.forward_timestamps)).as_dict("forward_iat")
        vector |= summarize(deltas(self.backward_timestamps)).as_dict("backward_iat")

        vector["length_p50"] = percentile(all_lengths, 0.50)
        vector["length_p90"] = percentile(all_lengths, 0.90)
        vector["iat_p50"] = percentile(deltas(all_stamps), 0.50)
        vector["iat_p90"] = percentile(deltas(all_stamps), 0.90)

        for flag in TCP_FLAGS:
            vector[f"flag_{flag}"] = float(self.flag_counts[flag])
        return vector


class FlowTracker:
    """Group packets into flows and expire them on idle or total timeout.

    Two timeouts are needed because real captures contain both conversations
    that end quietly (idle) and long-lived ones that should be reported in
    windows rather than held forever (hard).
    """

    def __init__(self, *, idle_timeout: float = 60.0, hard_timeout: float = 3600.0) -> None:
        if idle_timeout <= 0 or hard_timeout <= 0:
            raise ValueError("timeouts must be positive")
        if hard_timeout < idle_timeout:
            raise ValueError("hard_timeout cannot be shorter than idle_timeout")
        self.idle_timeout = idle_timeout
        self.hard_timeout = hard_timeout
        self._active: dict[FlowKey, Flow] = {}
        self._completed: list[Flow] = []

    @property
    def active_count(self) -> int:
        return len(self._active)

    def _expired(self, flow: Flow, now: float) -> bool:
        return (now - flow.end) >= self.idle_timeout or (
            now - flow.start
        ) >= self.hard_timeout

    def add(self, packet: Packet) -> None:
        """Route ``packet`` to its flow, expiring anything stale first."""
        for key, flow in list(self._active.items()):
            if self._expired(flow, packet.timestamp):
                self._completed.append(self._active.pop(key))

        key = FlowKey.from_packet(packet)
        flow = self._active.get(key)
        if flow is None:
            flow = Flow(key=key, initiator=(packet.source_ip, packet.source_port))
            self._active[key] = flow
        flow.add(packet)

    def consume(self, packets: Iterable[Packet]) -> "FlowTracker":
        for packet in packets:
            self.add(packet)
        return self

    def flush(self) -> list[Flow]:
        """Close every active flow and return all flows seen, oldest first."""
        self._completed.extend(self._active.values())
        self._active.clear()
        self._completed.sort(key=lambda flow: flow.start)
        return list(self._completed)

    def __iter__(self) -> Iterator[Flow]:
        return iter(self.flush())


def extract_features(packets: Iterable[Packet], **tracker_options) -> list[dict[str, float]]:
    """Convenience pipeline: packets in, one feature vector per flow out."""
    tracker = FlowTracker(**tracker_options).consume(packets)
    return [flow.features() for flow in tracker.flush()]
