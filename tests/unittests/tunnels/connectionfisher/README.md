# Connection selection and deferred startup

The client fixture starts three real candidate lines from a pooled application
line. A single test worker runs the dispatcher. Endpoint observers keep each
allocation available until the fixture has checked participant retirement,
zeroed protocol storage, timer removal and final pool return.

- [Client race](connectionfisherclient_reentrant_selection_test.c) covers
  queued probe and reply order, sibling loss, companion Init behind a large
  backlog, selection timeout and the winner’s independent output drain. The
  final-write cases queue 63, 64 or 65 queued responses and hold the transport.
  A receiver at capacity leaves the upload in the main line’s WW input. An already admitted upload
  can survive application Finish in the winner’s WW queue.
- [Server ordering](connectionfisherserver_est_reentry_test.c) injects input
  during backend Init while the reply producer is held. A transport Est goes through
  the worker FIFO after upstream replay.
- [Buffer and splice cases](connectionfisher_splice_test.c) build both roles
  with and without splice. The read wrapper checks that ready traffic
  preserves whole buffers. The server hands queued input to the transparent
  relay after the first body. A zero WW budget exercises refused retention during selection.

The source headers and [native registration](../../../cmake/native/connection-fisher.cmake)
give the exact CTest names.
