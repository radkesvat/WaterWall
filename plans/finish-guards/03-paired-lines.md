# Finish guards in paired connections and PipeTunnel

Follow the [shared instructions](README.md). Trace Finish from both public callback directions through shared close helpers. Apply proven removals within these paths.

## Writable paths

```text
tunnels/Bridge
tunnels/ConnectionFisherClient
tunnels/ConnectionFisherServer
tunnels/ConnectionStripeClient
tunnels/ConnectionStripeServer
tunnels/HalfDuplexClient
tunnels/HalfDuplexServer
tunnels/ReverseClient
tunnels/ReverseServer
tunnels/Internals/ConnectionStripeCommon
ww/net/pipe_tunnel.c
```

1. Map the exact line and sender at each callback. Bridge dispatches through its paired tunnel. ConnectionFisher can receive first Finishes on multiple children belonging to one main line. Trace selection, child unlinking, and the remaining main-line close through the client and server helpers. Follow ReverseClient's `reverseclientClosePair` and ReverseServer's `reverseserverFinishHalf` through activation, deadline expiry, and worker stop.
2. In HalfDuplex, trace the upload, download, and service lines independently. One side may finish while another still has bytes or is handling its own first Finish. Check `HalfDuplexServer/common/close.c` and both clients' and servers' Finish handlers before treating a cleared pairing slot as a duplicate. In `Internals/ConnectionStripeCommon/src/stripe.c`, separate application and lane Finish from protocol CLOSE/ACK and loss of a sibling lane.
3. In `ww/net/pipe_tunnel.c`, trace both direct handlers, `pipeReceiveFinish`, and the message refusal and drain-expiry paths. A worker message already queued before detachment can still reach its receiver. Prove an entry guard redundant for each caller that can reach it, or confine the removal to the proven path.
4. Review the diff for exactly-once destruction and directional forwarding. Identify later verification covering sibling closure during a callback, an upload finishing before the response drains, and an admitted pipe message arriving after detachment. Report retained guards with the independent event that justifies them. Skip tests and builds.
