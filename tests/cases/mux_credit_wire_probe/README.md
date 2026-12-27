# Credit Mux wire and admission probe

Run `ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.mux_credit_wire_probe$'`
after building the production executable. The probe runner supplies one worker,
a private Linux network namespace, loopback and a 40-second deadline.

The probe speaks Credit Mux independently to both endpoints. Each endpoint
uses the numeric selector `"wire-version": 2` to check configuration compatibility.
It checks the exact receive offers from two chains in the same process.
The runner selects the `client` RAM profile (M1), with 16 MiB per child and
64 MiB per parent. Both chains need 32 bytes of aligned padding. The client
uses the default 1,024 slots and the server overrides this to two. The
[packed queue calculation](../../../tunnels/Internals/MuxCommon/src/credit/ledger.c)
leaves 1,894 payload blocks per child and 5,913 or 7,957 blocks per parent
respectively, each carrying 8 KiB.

The M1 receive and write limits reserve 96 MiB per parent. The server's
192 MiB node budget admits two idle carriers. The third must see EOF before
it sends a preface. Both admitted carriers remain usable. Before reusing
capacity in the next scenario, the probe shuts down each carrier's write
side and waits for EOF. Otherwise the server can accept the next connection
while it still counts the previous carriers against the budget. The client
has a separate 96 MiB budget and must recover it after carrier loss and timeout.

- `TcpListener → MuxServer → Router → TcpConnector` connects the probe to the
  echo service from [the Reactive Mux admission fixture](../muxserver_admission_idle_probe/).
  Each parent permits two wire sessions. Filling the instance's two live slots
  on the first parent forces a resource refusal on a second parent within its
  negotiated capacity. The probe checks RESET with crossed DATA, idle expiry,
  sibling traffic during both admission refusal and download credit exhaustion,
  sparse releases, a full 1 MiB first frame, slot reuse after DONE, invalid
  controls and fragmented startup including a coalesced Ping.
- `TcpListener → MuxClient → TcpConnector` connects applications to the probe's
  carrier socket. The probe advertises two slots, a 16 KiB floor, a 1 MiB child
  ceiling and a 1 MiB + 16 KiB parent ceiling. After the first child fills its
  window, the sibling must still exchange bytes. A fragmented RELEASE grants
  exactly one byte. Further releases must respect FlowPause. The test verifies
  the suffix after Resume, delivery of the last DATA before carrier EOF,
  handshake timeout and an empty child on a replacement parent.

Success requires exact payloads, controls and terminal ordering, expected EOF
at each failure boundary and clean shutdown of the echo connections and runtime.
The timeout case takes about ten seconds. These small windows test credit
boundaries and do not measure throughput.

The other `waterwall.mux_credit_*` paired registrations use
[private copies of the original cases](../../mux_credit_case.py) and select
`"flow-control": "credit"` at both endpoints. See the [flow-control probe](../mux_flow_control_probe/)
for matching and mismatched endpoints. Select the functional Credit Mux cases with
`ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.mux_credit_'`.
The [pressure probes](../mux_parent_pressure_probe/) run in the opt-in stress lane.
