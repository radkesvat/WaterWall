# TLS, Reality, and StreamFragmenter

Execute the [shared instructions](README.md). Edit only first-party production code in these repository-relative directories. Exclude vendored BoringSSL and Brotli.

```text
tunnels/TlsClient
tunnels/TlsServer
tunnels/RealityClient
tunnels/RealityServer
tunnels/Internals/TlsBufferBio
tunnels/Internals/TlsRecordShapingCommon
tunnels/Internals/RealityCommon
tunnels/Internals/StreamFragmenter
```

Inspect both Finish handlers of each node and every helper or callback that can initiate, defer, or complete closure. Start with `TlsClient/upstream/fin.c`. Trace every writer of `upstream_finished` and every entry into the handler. Remove the entry return that requires a second upstream Finish on the same line. Keep the assignment before the first ciphertext handoff. The wire may send downstream Finish during that handoff, and pressure callbacks must still honor the finished source.

Follow TlsServer peer `close_notify`, deferred output, and fallback replay. Track RealityClient's terminal alert across the TLS takeover and RealityServer's cover destination and protected branch through `realityserverCloseDestinationForAuthorization()`. For each guard, establish which branch sent Finish and which exact direction was still open. Include StreamFragmenter's assembly and delay timers, both Finish handlers, and shared resource cleanup. Check helper callers for local errors, partial initialization, and ownership transfers before removing a return.

Apply every proven removal. Identify later verification in `tlsclient_close_lifecycle_test.c`, `tlsserver_fallback_finish_lifetime_test.c`, and the Reality close-lifecycle fixtures, including wire Finish during final output. Report retained guards with their trigger. Run no tests or builds.
