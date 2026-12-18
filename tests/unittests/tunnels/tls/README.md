# TLS lifecycle coverage

TLS and Reality lifecycle fixtures distinguish early transport Est from the
one-shot handshake-completion hook. They verify bounded plaintext FIFO release,
authentication, key/sequence handling and callback-driven close. See
[tlsclient_close_lifecycle_test.c](tlsclient_close_lifecycle_test.c) and the
[Reality client](../reality/reality_close_lifecycle_client.c) and
[server](../reality/reality_close_lifecycle_server.c) fixture modules.

The [client](tlsclient_managed_fixture.h) and [server](tlsserver_managed_fixture.h)
helpers initialize TLS slots through a finalized chain. The test drives the
in-memory handshake explicitly. An observer checks logical retirement and
the last reference after the worker has delivered any queued callbacks.
Bounded cases starting outside dispatch check the result at that outer
boundary. A nested request cannot require a reverse callback to have run.

RealityClient uses the private TLS slot on the same line. Its simulated wire
checks the sequence of records it receives independently of the sender's
current counter. RealityServer holds separate observations for the frontend
and visitor. Its handoff cases queue visitor replies on both sides of CONFIRM,
including one behind CONFIRM but ahead of visitor cleanup. The worker Stop
case checks two live visitor lines, quiescence refusal and repeated Stop.
