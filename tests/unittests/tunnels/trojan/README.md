# Trojan server socket coverage

The native Linux `trojanserver_{tcp,tcp_db,udp,fallback,fallback_http}_splice_{true,false}` cases use
real socket peers and the same namespace/strace pattern as the client cases.
They verify authenticated server-first TCP, multiple real UDP destinations and
empty datagrams, exact fallback replay, actual splice transfers and orderly
shutdown. The database variant verifies the inserted UserController and rejects a
second authenticated connection at its live connection limit. The server native
units additionally cover early backend replies,
association-wide pressure, authentication boundaries, budgets and pipe fallback;
the existing fallback lifetime fixture covers mixed final batches as well.
The `fallback_http` cases check local HTTP replies immediately followed by Finish
without Est, with zero and nonzero fallback delay. HttpProxyServer disables splice
for these chains even when requested; native tests cover the same callback order
with ordinary and real-pipe replies.

See [trojanserver_splice_test.c](trojanserver_splice_test.c) for the native fixture and exact CTest variants.

Client flow-control cases cover ordinary combined first requests, timeout
configuration and cancellation, pre-Est input, UDP batches that finish through
an advisory hold and exact retention limits. Socket cases check later TCP splice traffic
after the deliberately materialized first request, timer fallback and shutdown
while waiting. The client/server source comments give the native selections.

The native cases use pooled normal lines and keep observation references
through retirement. `testUdpParserTurns` sends 4,096 datagrams to 64 new
destinations while the client is paused. A later payload opens a 65th
destination. The test checks body and endpoint order, pressure release,
first Init while the source fills its control reserve with Est and Stop with a parser
wakeup pending. The client `testUdpPause` also checks close on the first and
65th deliveries. The [destination tests](trojanserver_udp_dispatch.h) also
attach a backend between a wire hold and release in the same worker turn.
All destinations must observe the release, including the newest one.
`caseSourceCloseDuringStartup` in the fallback lifetime fixture distinguishes
a reply submitted during Init from the later delivery of that reply.

## Server operation counts

One Linux GCC Debug run per implementation used the same no-splice fixture
inputs, first with the original code and then with each change in place.
The UDP case sent 17 rounds of one-byte datagrams to 64 IPv4 destinations,
then applied and released a hold. Both runs delivered all 1,088 datagrams and
issued 64 callbacks for each signal. The account case built 1,024 local
users, looked up each in input order and checked one miss. All returned
credentials and lookup results matched.

| Operation | Before | After |
| --- | ---: | ---: |
| Backend inspections for reply pressure | 71,904 | 4,288 |
| Address re-encodes for backend lookup | 1,088 | 0 |
| Digest comparisons during account setup | 523,776 | 9,949 |
| Digest comparisons during lookup | 525,824 | 9,238 |

**Keep** all three changes. Backend inspections and both comparison counts
fell by over 90%, lookup re-encoding reached zero and the focused regression
tests passed. These checks measure work per input. They do not measure
elapsed time or network throughput.
