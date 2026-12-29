# RtmpServer

`RtmpServer` accepts a live publication from [RtmpClient](../RtmpClient/description.md) and connects it to the next node.
Each RTMP connection carries one ordered, full-duplex application byte stream. Peers must implement
WaterWall's `ww.data` messages. Ordinary video publishing and playback use a different payload format.

The node selects TCP from the destination transport offer during `Init`.
It closes lines whose offers do not include TCP.

## Typical placement

```text
RTMP   TcpListener → RtmpServer → TcpConnector
RTMPS  TcpListener → TlsServer → RtmpServer → TcpConnector
```

The listener opens the carrier port. For RTMPS, `TlsServer` presents the certificate and decrypts the
connection before RTMP sees it. The final connector selects the destination service.
See [TlsServer](../TlsServer/description.md) for certificate and private key settings.

## Minimal practical example

This node fragment accepts the default application and stream names. Define `service` as a
`TcpConnector` that can reach the backend, for example at `127.0.0.1:8080`.

```json
{
  "name": "rtmp",
  "type": "RtmpServer",
  "next": "service",
  "settings": {}
}
```

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `app` | `waterwall` | Accepted RTMP application name, 1–127 bytes. Must match the client. |
| `stream` | `tunnel` | Accepted live stream name, 1–255 bytes. Must match the client. |
| `payload-block-size` | `16384` | Maximum application bytes per outgoing message, an integer from 1 to 65,536. Each peer chooses its own value. |
| `peer-bandwidth-window` | RAM profile | Maximum unacknowledged RTMP bytes the client may send to this node, from 65,536 to 4,194,304. Controls uploads. |
| `handshake-timeout-ms` | `10000` | Time allowed for RTMP setup through publication acceptance, in milliseconds from 1 to 2,147,483,647. |
| `send-stall-timeout-ms` | `30000` | Time that queued application output may wait without progress toward the carrier, in milliseconds from 1 to 2,147,483,647. Idle sessions with empty queues can stay open. |

Use plain JSON integers for all numeric settings. Decimal points, exponents and quoted numbers are rejected.

The application and stream names select the publication. Protect a public listener separately if it should
accept only authorized clients. With ordinary verified RTMPS, the server certificate proves the server's
identity to the client.

### Tuning the receive window

`RtmpServer` advertises `peer-bandwidth-window` to the client. For downloads, set the window on
`RtmpClient`. The two windows can differ. An explicit byte count overrides the local `misc.ram-profile` default.

| RAM profile | Default window |
| --- | --- |
| `minimal`, `ultralow` or 0–2 (S1/S2) | `1048576` (1 MiB) |
| `client`, `client-larger`, `server` or 3–6 (M1 and above) | `2097152` (2 MiB) |

The sender reserves 8,192 bytes of the window for control traffic. A larger window can improve throughput
on high-latency links by letting the sender transmit more data while acknowledgements travel back.
It also raises the amount of decoded data this node can retain per
connection when the application is slow. Unread application and carrier
input share WaterWall's normal line budget.

## When the backend opens

After validating the application and stream names, `RtmpServer` submits Init
to the next node. If that node accepts the line, the server accepts the
publication and can exchange application bytes. A destination connection
may still be pending at that point. A refusal during Init closes the session
before the server announces a successful publication.

For example, place `VlessServer` directly after `RtmpServer`. VLESS reads the destination
from the first application bytes and then opens its outbound connection.

## Usage and troubleshooting

- **TCP connects but setup fails.** Check that the carrier reaches the correct plain or TLS listener and that both RTMP nodes use the same `app` and `stream`. If RTMP succeeds but the application connection fails, check the destination address and port from the server.
- **An application expects a reply after EOF.** Read any required reply before closing the application stream. RTMP can finish sending accepted data after application EOF. Its setup and send-stall timeouts still apply while the carrier is open.
- **The carrier reaches EOF during a write.** An orderly read EOF lets the adapter finish earlier writes even if an RTMP timeout expires. A transport error or the line closing deadline can still interrupt delivery.
- **Application reads have different sizes.** Delivery preserves byte order. Read sizes on either side can differ from RTMP message sizes.

For a custom build, the CMake option is `INCLUDE_RTMP_SERVER`. RTMP framing uses ordinary buffers and blocks
TCP splice on this chain.

For paired client and server configurations, see [Direct tunnel over RTMP and RTMPS](https://radkesvat.github.io/WaterWall-Docs/docs/examples/tunnels/direct-rtmp)
and [SOCKS5 proxy over RTMPS](https://radkesvat.github.io/WaterWall-Docs/docs/examples/proxies/rtmp).
