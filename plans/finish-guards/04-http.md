# HTTP client, server, and common code

Execute the [shared instructions](README.md). Edit only first-party production code in these repository-relative directories.

```text
tunnels/HttpClient
tunnels/HttpServer
tunnels/Internals/HttpCommon
```

Trace both directions of Finish through HTTP/1, split upload and download, HTTP/2, WebSocket, and custom upgrade. Inspect close helpers, direct calls to Finish handlers, parser completion, timer expiry, and worker stop. For each potentially redundant guard, identify the line creator, every writer of its state, the sender of the first close, and how the candidate could be reached again.

Start with `HttpServer/downstream/fin.c` and `finish_dispatching`. HTTP/2 input processing calls `httpserverTunnelDownStreamFinish()` directly when a deferred response has emitted END_STREAM. Determine whether final output can trigger this continuation while another close is on the stack. On the client, trace the downstream handler's `prev_finished` through the upstream handler's final write. A wire Finish during that write is a first close from the opposite side. Check how a split sibling can close and how an owned carrier can survive application Finish.

Remove guards proven redundant on all entry paths. Preserve single destruction and directional Finish while final chunks, WebSocket Close, or queued HTTP/2 DATA drain. Identify later verification in `httpserver_reentrant_finish_test.c`, `httpclient_reentrant_finish_test.c`, and `httpserver_split_callback_boundary_test.c`. Run no tests or builds.
