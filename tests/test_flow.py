import pytest

from flow_features import Flow, FlowKey, FlowTracker, Packet, extract_features
from flow_features.models import Direction

CLIENT = ("10.0.0.1", 51000)
SERVER = ("93.184.216.34", 443)


def packet(ts, length, *, from_client=True, flags=frozenset()):
    src, dst = (CLIENT, SERVER) if from_client else (SERVER, CLIENT)
    return Packet(
        timestamp=ts,
        length=length,
        source_ip=src[0],
        source_port=src[1],
        destination_ip=dst[0],
        destination_port=dst[1],
        flags=flags,
    )


class TestPacketValidation:
    def test_negative_length_rejected(self):
        with pytest.raises(ValueError, match="length"):
            Packet(0.0, -1, "a", 1, "b", 2)

    def test_port_out_of_range_rejected(self):
        with pytest.raises(ValueError, match="port"):
            Packet(0.0, 10, "a", 70000, "b", 2)

    def test_unknown_flag_rejected(self):
        with pytest.raises(ValueError, match="flags"):
            Packet(0.0, 10, "a", 1, "b", 2, flags=frozenset({"nope"}))


class TestFlowKey:
    def test_both_directions_share_one_key(self):
        forward = FlowKey.from_packet(packet(0.0, 100))
        backward = FlowKey.from_packet(packet(0.1, 100, from_client=False))
        assert forward == backward

    def test_different_protocols_are_different_flows(self):
        tcp = Packet(0.0, 10, "a", 1, "b", 2, protocol="tcp")
        udp = Packet(0.0, 10, "a", 1, "b", 2, protocol="udp")
        assert FlowKey.from_packet(tcp) != FlowKey.from_packet(udp)

    def test_readable_string(self):
        assert "<->" in str(FlowKey.from_packet(packet(0.0, 10)))


@pytest.fixture
def flow():
    f = Flow(key=FlowKey.from_packet(packet(0.0, 0)), initiator=CLIENT)
    f.add(packet(0.0, 100, flags=frozenset({"syn"})))
    f.add(packet(0.5, 1400, from_client=False, flags=frozenset({"syn", "ack"})))
    f.add(packet(1.0, 200, flags=frozenset({"ack"})))
    f.add(packet(2.0, 1400, from_client=False, flags=frozenset({"psh", "ack"})))
    return f


class TestFlow:
    def test_direction_is_relative_to_the_initiator(self, flow):
        assert flow.direction_of(packet(3.0, 10)) is Direction.FORWARD
        assert flow.direction_of(packet(3.0, 10, from_client=False)) is Direction.BACKWARD

    def test_counts_and_volume(self, flow):
        assert flow.packet_count == 4
        assert flow.byte_count == 3100
        assert len(flow.forward_lengths) == 2
        assert len(flow.backward_lengths) == 2

    def test_duration(self, flow):
        assert flow.duration == pytest.approx(2.0)

    def test_rates(self, flow):
        assert flow.packets_per_second() == pytest.approx(2.0)
        assert flow.bytes_per_second() == pytest.approx(1550.0)

    def test_download_upload_ratio(self, flow):
        # 2800 bytes down over 300 bytes up.
        assert flow.download_upload_ratio() == pytest.approx(2800 / 300)

    def test_flags_are_counted_across_packets(self, flow):
        assert flow.flag_counts["syn"] == 2
        assert flow.flag_counts["ack"] == 3
        assert flow.flag_counts["fin"] == 0

    def test_out_of_order_packet_rejected(self, flow):
        with pytest.raises(ValueError, match="precedes"):
            flow.add(packet(0.1, 100))

    def test_single_packet_flow_has_zero_duration_and_rates(self):
        f = Flow(key=FlowKey.from_packet(packet(0.0, 0)), initiator=CLIENT)
        f.add(packet(5.0, 100))
        assert f.duration == 0.0
        assert f.packets_per_second() == 0.0
        assert f.bytes_per_second() == 0.0


class TestFeatures:
    def test_vector_is_flat_and_numeric(self, flow):
        vector = flow.features()
        assert all(isinstance(value, float) for value in vector.values())

    def test_core_features_present(self, flow):
        vector = flow.features()
        for key in ("duration", "packet_count", "byte_count", "length_mean",
                    "forward_iat_mean", "iat_p90", "flag_syn"):
            assert key in vector

    def test_directional_statistics_differ(self, flow):
        vector = flow.features()
        assert vector["forward_length_mean"] != vector["backward_length_mean"]

    def test_single_packet_flow_produces_a_full_vector(self):
        f = Flow(key=FlowKey.from_packet(packet(0.0, 0)), initiator=CLIENT)
        f.add(packet(0.0, 64))
        vector = f.features()
        # No inter-arrival times exist, but the keys must still be there.
        assert vector["iat_count"] == 0.0
        assert vector["length_mean"] == 64.0


class TestTracker:
    def test_separates_distinct_conversations(self):
        other = Packet(0.0, 50, "10.0.0.2", 40000, "1.1.1.1", 53, protocol="udp")
        tracker = FlowTracker().consume([packet(0.0, 100), other])
        assert len(tracker.flush()) == 2

    def test_merges_both_directions_into_one_flow(self):
        tracker = FlowTracker().consume(
            [packet(0.0, 100), packet(0.2, 1400, from_client=False)]
        )
        flows = tracker.flush()
        assert len(flows) == 1 and flows[0].packet_count == 2

    def test_idle_timeout_splits_a_conversation(self):
        tracker = FlowTracker(idle_timeout=10.0).consume(
            [packet(0.0, 100), packet(100.0, 100)]
        )
        assert len(tracker.flush()) == 2

    def test_hard_timeout_splits_a_long_lived_conversation(self):
        tracker = FlowTracker(idle_timeout=50.0, hard_timeout=60.0)
        tracker.consume(packet(float(t), 100) for t in range(0, 121, 20))
        assert len(tracker.flush()) > 1

    def test_flush_is_ordered_by_start_time(self):
        later = Packet(50.0, 50, "10.0.0.9", 40000, "1.1.1.1", 53, protocol="udp")
        flows = FlowTracker().consume([packet(0.0, 100), later]).flush()
        assert flows[0].start <= flows[1].start

    def test_flush_empties_the_active_set(self):
        tracker = FlowTracker().consume([packet(0.0, 100)])
        assert tracker.active_count == 1
        tracker.flush()
        assert tracker.active_count == 0

    def test_iteration_yields_flows(self):
        assert len(list(FlowTracker().consume([packet(0.0, 100)]))) == 1

    def test_invalid_timeouts_rejected(self):
        with pytest.raises(ValueError, match="positive"):
            FlowTracker(idle_timeout=0)
        with pytest.raises(ValueError, match="shorter"):
            FlowTracker(idle_timeout=100, hard_timeout=10)


def test_extract_features_pipeline():
    vectors = extract_features([packet(0.0, 100), packet(1.0, 200, from_client=False)])
    assert len(vectors) == 1
    assert vectors[0]["packet_count"] == 2.0


def test_extract_features_on_no_packets():
    assert extract_features([]) == []
