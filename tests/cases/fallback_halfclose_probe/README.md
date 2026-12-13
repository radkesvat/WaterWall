# Fallback response draining on Linux

`waterwall.fallback_halfclose_probe` sends the same cleartext request through
TLS, VLESS, Trojan and Reality fallback paths. Each listener uses a small
send buffer so some of the 1 MiB response can still be queued when the local
backend finishes writing. Two ordinary TCP paths control for listener linger.

The [probe](probe.py) requires the exact request at the backend, the complete
response at the client and then EOF. It uses Linux `TCP_INFO` and late writes
to distinguish the two close policies inside one private namespace.

- After a fallback backend shuts down its write side, the listener must
  discard late input locally. The backend must receive EOF. The TLS case
  also checks expiry of the idle drain.
- After a full backend close, fallback must stop accepting late input.
  Ordinary connections follow their own `linger-on-normal-close` setting.

The [HTTP proxy case](../http_proxy_fallback_halfclose_probe/README.md)
reuses the same exchange with an authentication fallback.
