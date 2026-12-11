# Removed UDP stateless socket node

`waterwall.udpstatelesssocket_removed` attempts startup with a `UdpStatelessSocket`
node. The application must exit with status `1` and report that the node library
could not be loaded. The case uses the ordinary integration namespace harness and
requires no live peer.
