# HTTP proxies, SOCKS, and DNS

Execute the [shared instructions](README.md). Edit only first-party production code in these repository-relative directories.

```text
tunnels/HttpProxyClient
tunnels/HttpProxyServer
tunnels/Socks5Client
tunnels/Socks5Server
tunnels/Internals/DomainResolver
tunnels/Internals/HttpProxyCommon
tunnels/Internals/ProxyClientCommon
tunnels/Internals/SocksAddress
```

Inspect both Finish directions, all close helpers, and any parser, timeout, failure, or shutdown path that calls them. Begin with `DomainResolver/upstream/fin.c`. Trace every writer of `kDomainResolverPhaseClosing` and compare the entry guard with the check after a final FIFO handoff. Verify whether only a second source Finish could reach the former. A consumer Finish during the handoff can retire the borrower's state while its application line stays alive.

Trace HttpProxyClient's final chunk and `prev_finished`, and HttpProxyServer's `hpsCloseChild()` and `hpsClose()` for CONNECT, raw fallback, and response completion. Distinguish the owned child from the borrowed client. In both SOCKS nodes trace control replies, UDP association failure, relay cleanup, and a remote's Finish or removal while another line closes. Include DNS transport callbacks, canceled requests, and shared timer or parser helpers where they affect close ordering.

Implement removals proven across every caller. Record which independent state makes a retained guard reachable. Identify later verification in the HTTP proxy lifecycle fixtures, `socks5server_udp_close_reentrant_test.c`, and `domainresolver_flow_test.c` for consumer close during final handoff. Run no tests or builds.
