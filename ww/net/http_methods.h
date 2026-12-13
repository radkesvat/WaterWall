#pragma once

// Keep the method IDs in enum order. HTTP settings use the bare names,
// while the sniffer matches each name followed by a space on the wire.
#define WW_HTTP_METHOD_MAP(ENTRY)                                                                                      \
    ENTRY(kHttpDelete, "DELETE")                                                                                       \
    ENTRY(kHttpGet, "GET")                                                                                             \
    ENTRY(kHttpHead, "HEAD")                                                                                           \
    ENTRY(kHttpPost, "POST")                                                                                           \
    ENTRY(kHttpPut, "PUT")                                                                                             \
    ENTRY(kHttpConnect, "CONNECT")                                                                                     \
    ENTRY(kHttpOptions, "OPTIONS")                                                                                     \
    ENTRY(kHttpTrace, "TRACE")                                                                                         \
    ENTRY(kHttpCopy, "COPY")                                                                                           \
    ENTRY(kHttpLock, "LOCK")                                                                                           \
    ENTRY(kHttpMkcol, "MKCOL")                                                                                         \
    ENTRY(kHttpMove, "MOVE")                                                                                           \
    ENTRY(kHttpPropfind, "PROPFIND")                                                                                   \
    ENTRY(kHttpProppatch, "PROPPATCH")                                                                                 \
    ENTRY(kHttpSearch, "SEARCH")                                                                                       \
    ENTRY(kHttpUnlock, "UNLOCK")                                                                                       \
    ENTRY(kHttpBind, "BIND")                                                                                           \
    ENTRY(kHttpRebind, "REBIND")                                                                                       \
    ENTRY(kHttpUnbind, "UNBIND")                                                                                       \
    ENTRY(kHttpAcl, "ACL")                                                                                             \
    ENTRY(kHttpReport, "REPORT")                                                                                       \
    ENTRY(kHttpMkactivity, "MKACTIVITY")                                                                               \
    ENTRY(kHttpCheckout, "CHECKOUT")                                                                                   \
    ENTRY(kHttpMerge, "MERGE")                                                                                         \
    ENTRY(kHttpMsearch, "M-SEARCH")                                                                                    \
    ENTRY(kHttpNotify, "NOTIFY")                                                                                       \
    ENTRY(kHttpSubscribe, "SUBSCRIBE")                                                                                 \
    ENTRY(kHttpUnsubscribe, "UNSUBSCRIBE")                                                                             \
    ENTRY(kHttpPatch, "PATCH")                                                                                         \
    ENTRY(kHttpPurge, "PURGE")                                                                                         \
    ENTRY(kHttpMkcalendar, "MKCALENDAR")                                                                               \
    ENTRY(kHttpLink, "LINK")                                                                                           \
    ENTRY(kHttpUnlink, "UNLINK")                                                                                       \
    ENTRY(kHttpSource, "SOURCE")
