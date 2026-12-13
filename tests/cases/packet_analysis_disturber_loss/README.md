# Packet analysis disturber loss

## Topology

- `sender`: `PacketGenerator` → `loss`
- `loss`: `Disturber` → `receiver`
- `receiver`: `PacketCounter` (terminal or independently bound endpoint)

## Settings

`sender.duration-ms=100`.

## [Packet analysis](../../README.md#runner-verdicts)

- `waterwall.packet_analysis_disturber_loss`
