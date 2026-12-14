# api_authentication_server_views

Topology: `TcpListener -> APIServer` queries a separate `AuthenticationServer`;
a second private loopback `TcpListener -> AuthenticationServer` supplies real
`Authenticate`, `UpdateUser`, `PushUserStats`, password lookup and rejected
`AddNewUser` setup transactions. No
AuthenticationClient is required. Two event workers are active.

The probe checks exact status/detail/summary schemas, credential omission, IDs
above 2^53 and UINT64_MAX, complete multi-page traversal, status-only token
permissions, a cursor that remains usable after a usage batch and exact replay,
and a stale cursor after an accepted configuration edit. It also checks edit-token
publication, explicit editor permission, sparse conditional edits, stale-instance,
old-revision and unrelated-account conflicts, same-value updates and preservation
of accounting. A second APIServer with the minimum 1024-byte envelope cap accepts
an edit with a maximum-length, maximally escaped correlation ID. A committed
reply body is discarded after its length prefix arrives; a fresh get-user resolves
the outcome, and the old token cannot apply it twice. Existing producer edits
remain ordered with API edits. Independent creator permissions deny monitors,
auditors, editors and producer credentials access to creation. Default, empty-config
and fully configured creations check clean accounting, normalization, read-token
coherence, cursor invalidation, ID-first/credential/name/range failures and exact
IDs above 2^53. Creation also uses the minimum-cap gateway and preserves a
committed account after discarding its response; retrying the ID returns
`id_exists`. Existing protocol password lookup resolves the account and
`AddNewUser` cannot replace it. Reads leave the imported primary alone. First
producer enrollment checkpoints the table before appending its journal entry.
The periodic save is set to 60 seconds, beyond the 30-second probe deadline.
Journal commits have a separate lifetime from periodic primary saves.

Run through `waterwall.api_authentication_server_views` with the normal namespace
harness. It requires Linux network-namespace privileges and uses only loopback.
All credentials are deliberate public fixture values. The shared case runner
copies the database before startup and removes its private runtime files.

A separate password administrator has only get-user/change-user-password access;
monitor, auditor, editor, creator and producer credentials cannot rotate passwords.
The password cases verify exact Unicode/whitespace bytes, old-password rejection,
same-value revision increments, duplicate-credential refusal and token/cursor
invalidation. They push and exactly replay real producer usage across rotation,
check unchanged public configuration/accounting and use the minimum-cap gateway.
After a discarded rotation reply, the caller rereads redacted values and explicitly
resubmits the retained desired password with a fresh token. The original token
conflicts, and existing protocol lookup verifies the eventual credential without
adding a public credential-verification operation.

A dedicated reader has only the `get-user-changes` grant. The list and edit
principals cannot continue its read. The probe pauses a three-part baseline,
posts usage and a profile edit, then repeats the final part and applies the
first delta. This detects a moving baseline, skipped updates, replayed charges,
leaked edit tokens and missing coverage presented as measured zero. A later
delta checks administrative changes. Live two-location coverage has a separate
fixture.

The live API has no delete operation. The native provider fixture retires and
recreates a synthetic membership in one delta. To capture that reply after a
Debug run, invoke the native binary from the repository root.

```bash
WW_AUTH_FEED_EXAMPLE=1 build/linux-unit-tests/tests/unittests/Debug/authenticationserver_api_test
```
