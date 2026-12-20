# flow-features

Turn a stream of network packets into per-flow statistical feature vectors for
traffic classification and anomaly detection.

## Problem

Classifying network traffic — distinguishing a video stream from a file
upload, or normal traffic from a beaconing implant — is done on *flow*
statistics, not on individual packets. Producing those statistics means
grouping packets into bidirectional conversations, expiring them correctly, and
deriving volume and timing summaries for each direction separately.

Most tooling that does this is bound to a specific capture library or ships as
a monolithic command-line program. This package is the extraction logic on its
own: packets in, feature vectors out, no capture dependency and no I/O.

## What it does

- **Bidirectional flow grouping.** Both halves of a conversation map to one
  canonical five-tuple key, while the original initiator is retained so each
  packet can be labelled forward or backward.
- **Dual timeouts.** An *idle* timeout closes conversations that end quietly; a
  *hard* timeout reports long-lived ones in windows instead of holding them
  forever. Both are needed on real captures.
- **Directional statistics.** Volume and inter-arrival summaries are computed
  for the flow as a whole *and* per direction, because client and server
  behaviour differ — that asymmetry is often the signal.
- **Timing features.** Inter-arrival time count, total, min, max, mean, standard
  deviation, variance, plus interpolated 50th and 90th percentiles.
- **TCP flag counts** for all eight header flags.
- **Derived rates.** Packets/second, bytes/second and the download-to-upload
  byte ratio, each returning `0` rather than dividing by zero on a
  single-packet flow.
- **Strict inputs.** Negative lengths, out-of-range ports, unknown flags and
  out-of-order packets are rejected at the boundary instead of quietly
  producing nonsense statistics.

## Install

```bash
pip install -e ".[dev]"
```

Requires Python 3.10+. No runtime dependencies.

## Usage

```python
from flow_features import FlowTracker, Packet

packets = [
    Packet(0.0, 100,  "10.0.0.1", 51000, "93.184.216.34", 443, flags=frozenset({"syn"})),
    Packet(0.5, 1400, "93.184.216.34", 443, "10.0.0.1", 51000, flags=frozenset({"syn", "ack"})),
    Packet(1.0, 200,  "10.0.0.1", 51000, "93.184.216.34", 443, flags=frozenset({"ack"})),
    Packet(2.0, 1400, "93.184.216.34", 443, "10.0.0.1", 51000, flags=frozenset({"psh", "ack"})),
]

for flow in FlowTracker(idle_timeout=60.0).consume(packets):
    print(flow.key)                      # 10.0.0.1:51000<->93.184.216.34:443/tcp
    print(flow.packet_count)             # 4
    print(flow.duration)                 # 2.0
    print(flow.download_upload_ratio())  # 9.33 - mostly inbound
    features = flow.features()           # ~60 named float features
```

Straight to feature vectors:

```python
from flow_features import extract_features

vectors = extract_features(packets, idle_timeout=30.0, hard_timeout=600.0)
vectors[0]["bytes_per_second"]       # 1550.0
vectors[0]["forward_length_mean"]    # 150.0
vectors[0]["backward_length_mean"]   # 1400.0
vectors[0]["flag_syn"]               # 2.0
```

The vectors are flat `dict[str, float]`, ready to hand to any classifier:

```python
keys = sorted(vectors[0])
rows = [[v[k] for k in keys] for v in vectors]
```

## Feature groups

| Group            | Keys                                                            |
| ---------------- | --------------------------------------------------------------- |
| Volume           | `packet_count`, `byte_count`, `forward_packet_count`, `backward_packet_count` |
| Rates            | `packets_per_second`, `bytes_per_second`, `download_upload_ratio` |
| Packet size      | `length_*`, `forward_length_*`, `backward_length_*` (count/total/min/max/mean/std/var) |
| Size percentiles | `length_p50`, `length_p90`                                        |
| Inter-arrival    | `iat_*`, `forward_iat_*`, `backward_iat_*`                        |
| IAT percentiles  | `iat_p50`, `iat_p90`                                              |
| TCP flags        | `flag_fin`, `flag_syn`, `flag_rst`, `flag_psh`, `flag_ack`, `flag_urg`, `flag_ece`, `flag_cwr` |

## Architecture

| Module          | Responsibility                                                 |
| --------------- | -------------------------------------------------------------- |
| `models.py`     | `Packet` and the canonical `FlowKey`, with input validation.      |
| `statistics.py` | Dependency-free summaries, interpolated percentiles, timestamp gaps. |
| `flow.py`       | Flow accumulation, timeout handling, feature vector assembly.     |

```
src/flow_features/
    __init__.py   models.py   statistics.py   flow.py
tests/
    test_statistics.py   test_flow.py
```

## Tests

```bash
pytest
```

39 tests covering the cases that break naive implementations: a one-packet
flow (no inter-arrival times exist, but the feature keys must still be
present), zero-duration rate calculation, both directions collapsing to a
single key, idle and hard timeouts splitting a conversation, and rejection of
out-of-order packets.

## Known limitations

- **No packet capture.** Building `Packet` objects from a live interface or a
  pcap file is your job; feed them in from `scapy`, `dpkt`, `pyshark` or a CSV.
- **Packets must be time-sorted** per flow; out-of-order input raises rather
  than being buffered and reordered.
- **No TCP state machine.** Flags are counted, not interpreted — the tracker
  does not follow handshake or teardown state, so a flow closes on timeout
  rather than on `FIN`/`RST`.
- **No IP fragment reassembly**, and no distinction between header and payload
  bytes: `length` is whatever the caller supplies.
- **Memory grows with concurrent flows.** Active flows are held until they
  expire; a capture with very many simultaneous conversations needs a bounded
  eviction policy.

## License

MIT — see [LICENSE](LICENSE).
