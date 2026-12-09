# PreConnect probe

Checks the `PreConnectClient` / `PreConnectServer` pair: established spare carriers before any client, no destination dial for an idle spare, a client served by a carrier opened before it connected, overlapping warm applications and a separate cold-pool burst during recovery backoff (confirmed by the pool-miss diagnostic, with every client joined), spare expiry and replacement, and the server-side deadline for a line that never sends a byte.

Configured nodes and onward edges (`next`; listeners/connectors form the OS transport boundaries):

- `application`: `TcpListener` → `preconnect-client`
- `preconnect-client`: `PreConnectClient` → `carrier-out`
- `carrier-out`: `TcpConnector` (the probe's recording relay, which connects to `carrier-in`)
- `carrier-in`: `TcpListener` → `preconnect-server`
- `preconnect-server`: `PreConnectServer` → `destination`
- `destination`: `TcpConnector` (the probe's echo service)

- `cold-application`: `TcpListener` → `cold-pool` (`PreConnectClient`) → `cold-out` (`TcpConnector`), whose echo peer is deliberately started after the background retry deadline is armed.

CTest selections and overrides:

- `waterwall.preconnect_probe` — default runner settings.

Success: every stage prints `passed`. The relay records when each carrier connection opened and when it first carried client bytes; the echo service counts destination dials.
