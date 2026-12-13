# Packet analysis receiver head bridge

## Topology

- `receiver`: `PacketCounter` → `receiver-bridge`
- `receiver-bridge`: `Bridge` paired with `sender-bridge`
- `sender`: `TesterClient` → `sender-bridge`
- `sender-bridge`: `Bridge` paired with `receiver-bridge`

## Settings

`sender.packet-mode=true`, `sender.packet-ipv4={"source-ip": "198.51.101.10", "dest-ip": "203.0.113.20", "protocol": 253, "ttl": 64}`.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.packet_analysis_receiver_head_bridge`
