<!--
Documentation version: 157
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/JunkDatagramSender.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/JunkDatagramSender.mdx, and all files must keep the same documentation version.
-->

# JunkDatagramSender Node

## Overview

`JunkDatagramSender` is a composable middle tunnel that injects generated junk datagram payloads before the first upstream payloads of a line. It is intended for camouflage and protocol-noise experiments around UDP-like paths, while still preserving Waterwall's normal line lifecycle and callback directions.

The node forwards `Init` normally, then sends generated junk payloads when upstream payload callbacks arrive. The real upstream payload is forwarded after that junk batch has been sent. Regular payloads after the configured trigger count, downstream payloads and `Est` otherwise pass through unchanged. Only worker packet lines forward `Pause` and `Resume`.

When datagram generation is enabled, a normal line selects UDP from the
destination offer before `Init` continues. A line without a UDP offer is
closed. With zero triggers (`resend-again-times: 0`), no selected protocols,
or an effective maximum packet count of zero, the node preserves the offer.

## Typical placement

### Observe generated datagrams in a controlled UDP test

```text
sender:   UdpListener -> JunkDatagramSender -> UdpConnector
receiver: UdpListener -> LoggerTunnel -> BlackHole(passive)
```
Send a known UDP payload to the sender listener. Point its connector at the
receiver listener, set LoggerTunnel to `mode: "log"`, and set BlackHole to
`mode: "passive"`. The receiver logs the generated packets followed by the real
payload; it consumes them without an application response. The node settings
below choose the noise generators and trigger count.

There is no matching junk-removal node. A normal remote application receives
these extra datagrams too. Putting JunkDatagramSender before packet-mode
encryption authenticates the junk as application data; encryption does not
remove it. Use a production receiver only if it explicitly tolerates the chosen
noise. Keep this node on datagram-preserving paths: in a byte stream, injected
bytes become part of the application's stream.

## Minimal practical example

These are node fragments; define the referenced neighboring nodes in the surrounding configuration.

### Configuration Example

```json
{
  "name": "junk",
  "type": "JunkDatagramSender",
  "settings": {
    "packet-count-perline-min": 2,
    "packet-count-perline-max": 5,
    "resend-again-times": 1,
    "selected-protocols": ["dns", "ntp", "quic-http3", "rtp-rtcp-srtp"],
    "keep-sending-max-ms": 1500
  },
  "next": "udp-out"
}
```

## Configuration

### Settings

- `packet-count-perline-min` `(integer, optional)`
  Minimum number of junk packets generated each time an upstream payload triggers junk sending.
  Default: `1`

- `packet-count-perline-max` `(integer, optional)`
  Maximum number of junk packets generated each time an upstream payload triggers junk sending.
  The default is `1`. Setting both `packet-count-perline-min` and
  `packet-count-perline-max` to `0` disables generation.
  If you set only the maximum to `0`, the node raises it to the default minimum of `1`.

- `resend-again-times` `(integer, optional)`
  Number of upstream payload callbacks that trigger junk sending before forwarding the real payload. For example, `2` means the first and second upstream payloads each send a junk batch first. Default `1`; `0` disables junk sending.

- `selected-protocols` `(array of strings, optional)`
  Protocol module names eligible for packet generation. If omitted, all implemented modules are eligible. Use `all` to explicitly enable all implemented modules.

- `keep-sending-max-ms` `(integer, optional)`
  Default `0` disables delayed copies. When greater than zero, each generated junk packet is duplicated and scheduled once at a random delay between `1` and this value.

### Protocol Names

Accepted canonical names are:

- `dns`
- `dhcp`
- `ntp`
- `quic-http3`
- `rtp-rtcp-srtp`
- `stun-turn-ice`
- `mdns`
- `snmp`
- `syslog`
- `ipsec-nat-t`
- `sip`

Some shorter aliases are accepted, such as `quic`, `http3`, `rtp`, `stun`, and `ipsec-natt`.

### Disabled Protocol Names

These protocol modules are intentionally disabled until their packet generators are implemented. If a user lists one in `selected-protocols`, configuration fails.

- `tftp`
- `ssdp`
- `radius`
- `gtp-u`
- `gtpu`
- `game-udp-protocols`
- `game-udp`
- `game`
- `coap`

## Implementation details

### Module Contract

Each protocol module lives in `modules/` and exposes one generator:

```c
bool junkdatagramsender<Protocol>Generate(sbuf_t *buf, const junkdatagramsender_module_args_t *args);
```

The generator receives an already allocated `sbuf_t`, writes one datagram payload into it, sets the buffer length, and returns whether generation succeeded. The module owns only the bytes it writes; the node owns forwarding, scheduling, and buffer reuse.

The DNS module currently builds a real DNS query UDP payload with a question and optional EDNS(0) OPT record. DHCP builds valid-looking DHCPv4 client messages, NTP builds valid-looking NTP client requests, QUIC/HTTP3 builds QUIC Initial-like datagrams with HTTP/3 ALPN, RTP/RTCP/SRTP builds RTP media, RTCP control, and SRTP-shaped payloads, STUN/TURN/ICE builds connectivity-check and relay-control messages, mDNS builds multicast DNS query and announcement payloads, SNMP builds v1/v2c manager requests, Syslog builds RFC3164/RFC5424 messages, IPsec NAT-T builds keepalive, IKEv2, and ESP-in-UDP payloads, and SIP builds valid-looking SIP requests and responses. The disabled modules remain structural placeholders for future implementation and are not selectable by users.

### Lifecycle Notes

`JunkDatagramSender` stores a remaining trigger count and one publication flag per line. Init opens publication in both directions. The current flow callback protects an immediate batch. A normal receiver
can close during the first handoff. Its reverse `Finish` waits for the batch
to return, and dispatch recycles any later buffers addressed to a retired
receiver. On a worker packet line, a same-direction `Finish` can interrupt
the batch. The publication gate then stops generation and the node recycles
its remaining application buffer.

Delayed duplicates use the same line. Packet addresses travel in the packet itself.
The scheduler owns each copy on every submission result. On a normal line,
the dispatcher propagates `Finish` and runs registered cleanup. Cleanup
clears the trigger count and stops sends in both directions, including on abort.
Retirement cancels pending tasks.

On a worker packet line, the node stops sending payloads in both directions
before it forwards `Finish` in the received direction. The line stays live,
so delayed tasks check the publication flag before forwarding.

### Splice support

Generated junk and its delayed duplicates remain ordinary buffers. Incoming application payloads pass through opaquely, preserving their private-pipe bodies and existing ordering relative to immediate junk. Closed publication discards input, including a retained private pipe.

Ordinary fallback buffers remain accepted. Splice requires a supported Linux build, `misc.splice` enabled, no packet nodes, and support from every node in the finalized chain, including all branches and private helpers. The capability flag does not bypass these checks. No performance improvement is promised without measurement.

Packet configurations of this dual-layer node still do not enable splice.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerSameAsNext`, with `kNodeLayer3` and `kNodeLayer4Datagram` when generation is enabled |
| `layer_group_next_node` | `kNodeLayerSameAsPrev`, with `kNodeLayer3` and `kNodeLayer4Datagram` when generation is enabled |
| `required_padding_left` | `0` bytes |
