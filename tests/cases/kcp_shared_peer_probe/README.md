# KCP progress with a slow service on a shared UDP peer

`waterwall.kcp_shared_peer_probe` runs on private namespace loopback. Three
TCP streams use real KcpClient and KcpServer nodes. A UDP relay assigns
sessions A and B the same source port and C a separate port. It uses the
client nonce in the 40-byte KCP envelope to return each unchanged datagram
to the right client socket. Each session exchanges a tag before the next
handshake starts.

Service A leaves a 256 KiB upload unread so its small TCP receive buffer
fills. Within six seconds the client must receive A's entire 128 KiB reply
and services B and C must receive their markers. A's reply needs several
16-segment send windows, so it depends on returning acknowledgements.

The probe then allows eight seconds for the upload and any delayed bytes
to arrive. It verifies exact bytes and a final marker on each stream in
both directions. Progress only after A resumes fails the test. The probe
observes delivery at the endpoints. Native tests cover memory bounds and
protocol deadlines.
