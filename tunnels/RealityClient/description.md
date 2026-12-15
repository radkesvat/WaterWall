<!--
Documentation version: 154
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/RealityClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/RealityClient.mdx, and all files must keep the same documentation version.
-->

# RealityClient

## Overview

`RealityClient` implements Reality v2. It performs a real client TLS handshake through an internal `TlsClient`, derives fresh directional session keys from that handshake, and then takes over the raw connection. TLS 1.3 uses an authenticated request/ack/confirm handoff before application records begin; TLS 1.2 retains the existing immediate profile-aware takeover.

The node selects TCP from the destination transport offer during `Init`.
It closes lines whose offers do not include TCP.

## Typical placement

- `TcpListener -> RealityClient -> TcpConnector`

The configured `next` node is the transport to the Reality server. The client still needs TLS settings such as `sni` because the first phase is a real TLS handshake with the visitor domain through the server.


Both peers must share `password`, `algorithm`, `salt`, and `kdf-iterations`,
including their defaults, and use compatible handoff behavior. The visitor site
must match the client SNI and certificate verification. Camouflage assumes a
non-terminating on-path observer without the password or TLS traffic secrets
and without control of the cover destination. It does not survive TLS termination
or promise every browser timing or application behavior; read the
[full security limits](#security-model-and-limitations) before deployment.

## Minimal practical example

The JSON below is a **node fragment**, not a complete config file.
Replace the sample secret and transport/visitor node names, then complete
the surrounding listener, peer, and application branches described above.

### Example

```json
{
  "name": "reality-client",
  "type": "RealityClient",
  "settings": {
    "sni": "www.example.com",
    "verify": true,
    "password": "replace-with-a-strong-secret",
    "algorithm": "chacha20-poly1305"
  },
  "next": "server-tcp"
}
```


## Configuration

### Settings

- `sni` (string, required): passed to the internal `TlsClient`
- `verify` (boolean, optional): passed to the internal `TlsClient`, default `true`
- `ech-sni-trick` (non-empty string, optional): passed to the internal `TlsClient`
- `x25519mlkem768` (boolean, optional): passed to the internal `TlsClient`, default `true`
- `verbose` (boolean, optional): passed to the internal `TlsClient`, default `false`
- `password` (string, required): shared Reality secret, `1..32` UTF-8 bytes
- `algorithm` (non-empty string, optional): `chacha20-poly1305` (default) or `aes-gcm`
- `method` (non-empty string, optional): alias consulted only when `algorithm` is absent
- `salt` (string, optional): explicitly configured values must contain `1..32` UTF-8 bytes; default `waterwall-reality`
- `kdf-iterations` (integer, optional): key derivation rounds in `1..1000000`, default `12000`

Defaults apply only when an optional key is absent. A present optional key with the wrong JSON type is a startup error. When both `algorithm` and `method` are present, `algorithm` wins, including when it is malformed; the alias does not rescue an invalid primary value.

## Advanced behavior

### Security Model And Limitations

Generate a separate high-entropy `password` for each peer pair and keep it
private. For example, encode 24 cryptographically random bytes as Base64.
The resulting 32 ASCII characters occupy 32 UTF-8 bytes. Configure the
same text on both peers.

Reality accepts 1–32 bytes. With TLS 1.2, the server can authorize the
protected branch on the first authenticated Reality data record. With
TLS 1.3, the peers complete an authenticated request, acknowledgment and
confirmation exchange before protected traffic starts. In both modes, each direction accepts only
the next record in its session. This rejects duplicate records within a
session. Protection across connections depends on fresh TLS handshake
randoms.

The reviewed camouflage threat model is a non-terminating on-path observer. It may capture and reassemble the full bidirectional stream; inspect TLS record types, versions, lengths, directions, ordering, timing, visible nonces/IVs, and close behavior; manipulate bytes; and initiate probes while knowing the implementation. It is assumed not to know the Reality password or genuine TLS traffic secrets, not to terminate TLS, and not to control or collude with the configured cover destination. It also cannot alter a completed TLS handshake without failing TLS Finished verification.

Per-session Reality material depends on the fresh client and server randoms from the genuine TLS handshake. There is no independent Reality server challenge dedicated to session freshness. Cross-connection replay protection therefore assumes that the observer cannot predict or control both handshake randoms. A malicious or colluding cover destination that deliberately helps reproduce a previously observed handshake binding is outside this model; defending that stronger model would require an independently authenticated server challenge.

Reality camouflage reproduces selected public TLS record properties, including suite-specific record shapes, lengths, explicit nonces/IVs, controls, alerts, and close behavior. After takeover, however, the records contain Reality-AEAD ciphertext rather than genuine ciphertext under the cover connection's TLS traffic keys. Reality does not claim to survive TLS termination or to reproduce every Chrome timing distribution, write size, burst pattern, or higher-level application semantic. A TLS-terminating observer can test the real traffic keys against later records and is outside the reviewed camouflage boundary.

### Compatibility

This authenticated TLS 1.3 handoff is wire-incompatible with earlier unpublished Reality v2 builds, including builds that switched at `SSL_is_init_finished()`. Upgrade `RealityClient` and `RealityServer` together. TLS 1.2 record layouts and counters are unchanged. There is no old-layout or v1 fallback after authentication fails, and supplying the obsolete `max-frame-size` setting is a startup error. Changing the shared password invalidates future sessions; no server-side replay database is required.

## Implementation details

### Behavior

`RealityClient` forwards every transport `Est` on a live line, including repeats. The internal
`TlsClient` invokes a separate completion callback once to start takeover. Neither TLS completion
nor Reality activation emits another `Est`.

Application input can arrive after `Init` and before transport `Est`. Early plaintext and input
that arrives during another write wait in order. The queue allows up to 2 MiB of logical bytes
and 8 MiB of allocation charge, including the active queued buffer. Exceeding either limit
closes the line through its owner. After takeover, the writer drains the queue in order
without waiting for advisory `Resume`. A direct write can exceed the queue limits.

The first retained plaintext buffer is published before requesting source Pause. Once authenticated activation and
FIFO completion release that local hold, the node sends Resume only if the next side is also unpaused. The latest
received Pause/Resume and the local plaintext hold are independent reasons to pause the source; neither reason
releases the other. Received notifications, including repeats, forward while the local hold is clear. They do not
gate ready output. Incoming TLS and authenticated handoff records continue to make progress during the protocol wait.
RealityClient stays active after takeover because it must encrypt, authenticate and sequence every record; it cannot
permanently bypass itself.

On upstream `Init`, `RealityClient` initializes its own line state and forwards `Init` into the internal `TlsClient`. When the TLS handshake completes, it captures the negotiated TLS version, cipher suite, client random, server random, and (for TLS 1.2) the next BoringSSL write sequence while the SSL object is still available. It selects a shared record profile and derives independent client-to-server and server-to-client keys and IVs from the captured values and password-derived root key. An unsupported negotiated suite aborts takeover instead of falling back to another record shape.

TLS 1.2 then follows the existing immediate release path. For TLS 1.3, `RealityClient` retains BoringSSL, enters handoff drain mode, and sends authenticated `HANDOFF_REQUEST` at client-to-server sequence `0`. While waiting for `HANDOFF_ACK`, the client checks each complete record using separate plaintext storage. If the check fails, BoringSSL receives the original bytes with the Reality sequence unchanged. Any protocol output BoringSSL generates is sent upstream before later Reality controls. After authenticating ACK at server-to-client sequence `0`, the client releases BoringSSL, sends `HANDOFF_CONFIRM` at client-to-server sequence `1`, and releases queued application data beginning at sequence `2`, even during advisory Pause. Application payload is never sent before confirmation.

From takeover onward, upstream payload is AEAD-encrypted and framed as TLS application-data records; downstream records are authenticated, decrypted, and forwarded as cleartext. Each direction accepts only its next implicit 64-bit sequence number. Duplicate, deleted, reordered, reflected, or cross-connection records fail authentication and close an authorized line. Counters never wrap.

Shutdown is role-specific. Before an authenticated TLS 1.3 ACK, local finish, cover TLS close, malformed cover input, or raw wire finish closes without a synthetic Reality alert. After handoff, a local upstream finish destroys Reality state and finishes only the wire side; it never synthesizes `close_notify`. An authenticated server `close_notify` is consumed without a response, then RealityClient immediately destroys its state and closes both still-open sides. It never waits for a later TCP FIN, so an authenticated peer cannot pin the connection open by withholding FIN. Authenticated record corruption detected locally is the client's only alert-producing path and emits at most one TLS-shaped fatal `bad_record_mac` before both sides close; a received fatal alert likewise closes both sides immediately without a response. No setting controls this policy.

All these paths borrow the original normal line, including TLS handshake and takeover. A terminal WaterWall `Finish`
received during the final alert handoff immediately retires local state and finishes the still-open direction before
returning. A wire-side Finish reaches the line owner synchronously; an owner-side Finish never reflects back to it.
The suspended alert sender stops when the exact line or its Reality association has retired.

Reality automatically limits each application plaintext fragment to `16384` bytes and immediately splits larger WaterWall payload callbacks without buffering across callbacks. The visible takeover layout follows the negotiated cover TLS profile:

- TLS 1.3 uses `Reality-AEAD(payload | encrypted inner type 0x17) | 16-byte tag`, with no visible nonce or prefix. The body is `payload + 17` bytes and reaches `16401` bytes for a full fragment.
- TLS 1.2 ChaCha uses `Reality-AEAD(payload) | 16-byte tag`, with no visible nonce or prefix. The body reaches `16400` bytes.
- TLS 1.2 AES-GCM uses `8-byte explicit nonce | Reality ciphertext | 16-byte tag`; client records continue BoringSSL's captured TLS write sequence in big-endian form.
- TLS 1.2 AES-CBC uses `16-byte random explicit IV | block-aligned opaque body`. Its authenticated inner plaintext carries a two-byte payload length and zero filler so the public length matches the suite's TLS MAC and minimum-padding formula. Reality does not perform CBC encryption. Full-fragment GCM and CBC/SHA-1 bodies are `16408` and `16432` bytes.

Alert records match BoringSSL's public shutdown shapes: TLS 1.3 uses outer application data with a 19-byte body and encrypted inner alert type; TLS 1.2 GCM, CBC/SHA-1, and ChaCha use outer alert records with 26-, 48-, and 18-byte bodies respectively. Alert semantics are encrypted, and application data and alerts share one sequence in each direction. These are Reality-AEAD camouflage records, not genuine TLS closure or TLS-key alert encryption.

The three TLS 1.3 handoff controls also use outer application data and encrypted inner application type. Their versioned plaintext contains the AAD-matching control code plus authenticated CSPRNG padding selected by the shared wire-length policy; padding is never exposed to the application. The TLS body length is sampled uniformly from `22..1172` bytes (`3..1153` padding bytes), the range observed across the covered BoringSSL post-handshake paths. Control kind, session, direction, TLS version, header, and strict sequence are authenticated, so request, ACK, confirmation, application, and alert records cannot substitute for one another. There is no control-length JSON setting.

Visible prefixes are authenticated camouflage and are never used as Reality AEAD nonces. Reality nonces still come from the directional secret IV and independent Reality replay sequence. The node advertises the worst-case `21` bytes of left padding (`5 + 16`).

### Node Metadata

Source-backed metadata:

This node explicitly disables splice for the entire chain through
`kNodeFlagBlocksSplice`, even if `kNodeFlagSupportsSplice` is also set.

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `21` bytes |
