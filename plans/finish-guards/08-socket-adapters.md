# Socket adapters and shared TCP close handling

Apply the [shared instructions](README.md). Edit only first-party production code in these directories.

```text
tunnels/TcpConnector
tunnels/TcpListener
tunnels/TcpUdpConnector
tunnels/TcpUdpListener
tunnels/UdpConnector
tunnels/UdpListener
tunnels/UdpStatelessSocket
tunnels/RawSocket
tunnels/Internals/TcpAdapterCommon
```

Start with `udpconnectorLineDetach()` in `UdpConnector/common/socket_pool.c`. Trace every caller by disposition, including Finish, socket failure, idle expiry, queue overflow, Init rollback and worker drain. Compare the `!ls->finishing` check on entry to the Finish flush with the use of `ls->finishing` in socket retirement. A write during the flush can synchronously close a shared socket and affect other bindings. Determine separately whether the same adjacency can enter the Finish flush twice and whether a WIO callback must leave cleanup to an active Finish. Remove only the guards proven redundant.

Map the TcpUdp dispatchers to the selected TCP or UDP child. Trace TCP listener-owned lines and connector-borrowed lines through received Finish, local I/O error, idle expiry and stop. Check who detaches WIO userdata before close and which callback may still fire as queued writes linger after the line has finished. Inspect the shared adapter write queue and linger completion. Evaluate fatal live-descriptor and inventory invariants under the documented adapter contracts.

For UdpListener and UdpStatelessSocket distinguish owner-created peer lines, dynamic endpoint handles, borrowed transports and packet-line use where applicable. Follow registry removal through idle and adjacent closure. In RawSocket inspect packet callback registration and device/worker stop paths. Compare the entry conditions on each close source with the predicates that suppress late socket callbacks or sends on retired bindings.

For later verification identify the TCP pause/close and linger cases, UDP pooled socket retirement during a final write, dynamic-listener stop and the owned-line Finish fixture for UdpStatelessSocket. Include the TcpUdp selection-failure case if its dispatch changes. Leave builds and tests to the maintainer.
