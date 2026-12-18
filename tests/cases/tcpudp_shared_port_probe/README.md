# Concurrent TCP and UDP on one listener port

The two-worker namespace case `waterwall.tcpudp_shared_port_probe` connects `TcpUdpListener` directly to a packet-balanced `TcpUdpConnector`. The client and backend each use one port for both transports. A TCP request stays unanswered until both UDP exchanges finish. Closing the backend stream must produce EOF at the client and leave the same UDP binding available for a further exchange.

The probe checks stream bytes, UDP boundaries, an empty datagram and both address pairs. It requires the Linux namespace runner and loopback only. Native selector tests cover retirement and shutdown accounting.
