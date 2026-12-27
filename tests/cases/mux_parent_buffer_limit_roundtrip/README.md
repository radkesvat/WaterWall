# Mux parent buffer limit roundtrip

## Topology

- `tester-client`: `TesterClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`, `mux-client.child-buffer-limit=2097152`, `mux-client.parent-buffer-limit=0`, `mux-server.child-buffer-limit=2097152`, `mux-server.parent-buffer-limit=8388608`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.mux_parent_buffer_limit_roundtrip` uses Reactive Mux by default.
  Each child receive direction has a 2 MiB limit on queued records and
  buffer charge. The server also charges these records and retained
  carrier assembly to the shared 8 MiB parent budget. The client has
  no aggregate receive limit.
- `waterwall.mux_credit_parent_buffer_limit_roundtrip` selects Credit Mux with `"flow-control": "credit"` on both endpoints in a [private copy](../../mux_credit_case.py). Both receivers use eight slots, a 3 MiB child limit and a finite 16 MiB parent limit to allow full first-frame reconstruction.

The following cases change one setting on that Credit Mux pair. Each must
produce the matching startup diagnostic and exit status 1.

| CTest | Refused setting |
| --- | --- |
| `waterwall.mux_credit_invalid_version` | Boolean `wire-version` |
| `waterwall.mux_credit_invalid_flow_control` | `"flow-control": "adaptive"` |
| `waterwall.mux_credit_conflicting_selectors` | `"wire-version": 1` alongside `"flow-control": "credit"` |
| `waterwall.mux_credit_unlimited_parent` | Zero parent receive limit |
| `waterwall.mux_credit_insufficient_budget` | 1 MiB child budget |
| `waterwall.mux_credit_zero_resume_threshold` | Zero `child-buffer-resume-threshold` |
