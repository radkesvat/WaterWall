# Stream transforms, packet transforms and traffic generators

Apply the [shared instructions](README.md) across the complete scope below. Inspect registered callbacks even for the small templates and transparent nodes.

```text
tunnels/BlackHole
tunnels/Disturber
tunnels/EncryptionClient
tunnels/EncryptionServer
tunnels/HeaderClient
tunnels/HeaderServer
tunnels/Internals/EncryptionCommon
tunnels/Internals/ObfuscatorCommon
tunnels/JunkDatagramSender
tunnels/KeepAliveClient
tunnels/KeepAliveServer
tunnels/ObfuscatorClient
tunnels/ObfuscatorServer
tunnels/SpeedTestClient
tunnels/SpeedTestServer
tunnels/TesterClient
tunnels/TesterServer
tunnels/UdpOverTcpClient
tunnels/UdpOverTcpServer
tunnels/logger
tunnels/template
```

1. Start with the two directional close helpers in `HeaderServer/common/helpers.c`. Trace what can leave `phase == kHeaderServerPhaseNone` on a live line, including deferred next Init, protocol error, header bypass, and any suspended callback. Determine which of those routes can still *enter* each helper. Check KeepAlive's Finish helpers against watchdog expiry, malformed frames and reentrant frame delivery. Follow both members of the encryption, obfuscation and UDP-over-TCP pairs through their shared routines and compare their stream and packet roles where applicable.
2. In `Disturber` and `JunkDatagramSender`, trace both Finish directions on normal and persistent packet lines. Follow delayed, reordered or generated Payload that was admitted before a direction closed. Check for duplicate-entry guards separately from publication checks in delayed work and the required cleanup of held buffers. Verify Finish behavior on BlackHole, logger and template through their actual registrations.
3. In `SpeedTestServer/common/helpers.c`, follow every caller of `speedtestserverCloseLineInternal()`, including how it uses `already_closing`. Separate tunnel Finish from protocol END/REPORT, sender completion, failed scheduling and final stats accounting. In SpeedTestClient and both Tester nodes, trace worker stop and any scheduled or timed completion into the same owned line or worker slot. Identify the point where a slot is invalidated and the point where the line dies. Verify direction-specific packet-mode handling before applying any normal-line simplification.

Remove the branches whose invalid duplicate would be the only way to enter them. Report actual surviving paths for the others. Defer builds and tests. Later review should exercise Finish during parsed-header startup, a nested close during frame delivery, delayed junk publication on a finished packet direction, and a worker stop with outstanding generated traffic. Relevant fixtures are under `tests/unittests/tunnels/{header,keepalive,junk,disturber,speedtest,tester}`.
