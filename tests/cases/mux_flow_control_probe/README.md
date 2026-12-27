# Reactive Mux and Credit Mux selection

Build the production executable and run
`ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.mux_flow_control_probe$'`.
The probe runner supplies one worker, a private Linux network namespace,
loopback and a 20-second deadline.

The probe drives four `TcpListener → MuxClient → TcpConnector` chains. Each
connects to one of two `TcpListener → MuxServer → TcpConnector` chains. The
probe owns the backend on port 26916.

| Application port | Client selector | Server selector | Expected result |
| --- | --- | --- | --- |
| 26910 | `"flow-control": "reactive"` | Omitted, defaults to Reactive Mux | Bidirectional traffic |
| 26911 | `"flow-control": "credit"` | `"wire-version": 2` and adaptive downloads | Bidirectional traffic |
| 26912 | `"flow-control": "reactive"` and `"wire-version": 1` | Credit Mux | Reject the Reactive Mux opening frame |
| 26913 | `"flow-control": "credit"` and `"wire-version": 2` | Reactive Mux | Reject the Credit Mux preface |

Both mismatched parents must give their applications EOF without opening a
backend connection. Check both rejection reasons and every node's effective
selection, selector source and adaptive setting in the startup log. Each
matched pair exchanges exact payloads before and after the failures.
Both matched Reactive Mux nodes use a zero `child-buffer-resume-threshold`.
This disables the backlog-only Pause trigger. A sibling on each matched
carrier sends a final response immediately before EOF. Verify exact
delivery and continued traffic on the original child.

For conflicting selectors on one node, see the
[configuration refusals](../mux_parent_buffer_limit_roundtrip/). The
[Credit Mux wire probe](../mux_credit_wire_probe/) checks the numeric selector
against an independent peer.
