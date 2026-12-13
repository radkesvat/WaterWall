# HTTP proxy authentication fallback and TCP close

`waterwall.http_proxy_fallback_halfclose_probe` sends a valid proxy request
without credentials to two `HttpProxyServer` instances. Each must select its
fallback connector. One listener uses default linger and the other disables
`linger-on-normal-close`.

The [shared Linux probe](../fallback_halfclose_probe/README.md) checks
the exact replayed request and the complete 1 MiB response before EOF.
Both listeners must discard late writes locally after a backend half-close
and stop accepting them after a full close. The backend and listeners share
the runner's private network namespace.
