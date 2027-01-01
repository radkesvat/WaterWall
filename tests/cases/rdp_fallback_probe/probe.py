"""RdpServer fallback bridge probe. CTest: waterwall.rdp_fallback_probe.
A local mock "Windows" backend answers the RDP CR/CC exchange and TLS (same or a
different leaf certificate, or a non-intercepted protocol). Checks: exact CR/CC
pass-through, record grouping, classification deadline replay, private session
with the backend retired, leaf mismatch, raw pass and an unreachable backend.
"""
import os
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

HOST = "127.0.0.1"
CR = bytes.fromhex("030000130ee00000000000010008000b000000")
CC_HYBRID_EX = bytes.fromhex("030000130ed000000000000200080008000000")
CC_SSL = bytes.fromhex("030000130ed000000000000200080001000000")
M0_PREFIX = bytes.fromhex("3065a003020106a15e30")
APP_PORT = 26670
LOCK = threading.Lock()
SESSIONS = []   # one dict per mock connection
APP_CONNECTIONS = []


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("short read")
        data += chunk
    return data


def mock_conn(conn, cert, key, cc, raw, record, delay=0):
    try:
        conn.settimeout(10)
        record["cr"] = recv_exact(conn, 19)
        if cc is None:                 # silent backend: never confirms
            while conn.recv(4096):
                pass
            record["eof"] = True
            return
        conn.sendall(cc)
        if raw:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                record["chunks"].append(len(data))
                record["data"] += data
                conn.sendall(data)
            record["eof"] = True
            return
        time.sleep(delay)              # slow TLS: the frontend must hold early records
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        tls = ctx.wrap_socket(conn, server_side=True)
        record["handshake"] = True
        while True:
            data = tls.recv(65536)
            if not data:
                record["eof"] = True
                break
            record["chunks"].append(len(data))
            record["data"] += data
            tls.sendall(data)
    except Exception as exc:  # recorded, asserted by the cases
        record["error"] = repr(exc)
        record["eof"] = True
    finally:
        record["done"] = True
        conn.close()


def serve_mock(port, cert, key, cc, raw=False, delay=0):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((HOST, port))
    ls.listen(16)

    def loop():
        while True:
            conn, _ = ls.accept()
            rec = {"port": port, "cr": None, "chunks": [], "data": b"", "eof": False,
                   "handshake": False, "done": False, "error": None}
            with LOCK:
                SESSIONS.append(rec)
            threading.Thread(target=mock_conn, args=(conn, cert, key, cc, raw, rec, delay), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def serve_app():
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((HOST, APP_PORT))
    ls.listen(16)

    def one(conn):
        with LOCK:
            APP_CONNECTIONS.append(1)
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        finally:
            conn.close()

    def loop():
        while True:
            conn, _ = ls.accept()
            threading.Thread(target=one, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def connect(port):
    deadline = time.monotonic() + 8
    while True:
        try:
            return socket.create_connection((HOST, port), timeout=5)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def wait_for(pred, what, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return
        time.sleep(0.02)
    raise AssertionError("timeout waiting for " + what)


def tls_client(sock):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx.wrap_socket(sock, server_hostname="rdp.integration.test")


def recv_records(tls, total):
    sizes = []
    got = 0
    while got < total:
        chunk = tls.recv(65536)
        if not chunk:
            raise AssertionError("EOF before the full echo")
        sizes.append(len(chunk))
        got += len(chunk)
    return sizes


def expect_closed(sock, what, timeout=6):
    sock.settimeout(timeout)
    try:
        data = sock.recv(4096)
    except (ConnectionResetError, ssl.SSLError):
        return
    if data:
        raise AssertionError(what + ": unexpected data " + repr(data[:20]))


def mock_for(port, n_before):
    with LOCK:
        recs = [r for r in SESSIONS if r["port"] == port]
    if len(recs) <= n_before:
        raise AssertionError("no new mock connection on %d" % port)
    return recs[n_before]


def count(port):
    with LOCK:
        return len([r for r in SESSIONS if r["port"] == port])


def case_ordinary_bridge():
    n = count(26660)
    s = connect(26650)
    s.sendall(CR)
    if recv_exact(s, 19) != CC_HYBRID_EX:
        raise AssertionError("CC was not forwarded unchanged")
    tls = tls_client(s)
    sizes = [100, 5000, 17, 20000]
    for size in sizes:
        tls.sendall(bytes([size % 251]) * size)
        time.sleep(0.05)
    expect = [100, 5000, 17, 16384, 3616]
    got = recv_records(tls, sum(sizes))
    if got != expect:
        raise AssertionError("client echo grouping %r != %r" % (got, expect))
    tls.close()
    rec = mock_for(26660, n)
    wait_for(lambda: rec["done"], "mock close")
    if rec["cr"] != CR:
        raise AssertionError("backend did not get the exact CR")
    if rec["chunks"] != expect:
        raise AssertionError("backend grouping %r != %r" % (rec["chunks"], expect))
    print("ordinary bridge: passed", flush=True)


def case_deadline_replay():
    n = count(26660)
    s = connect(26654)
    s.sendall(CR)
    recv_exact(s, 19)
    tls = tls_client(s)
    tls.sendall(M0_PREFIX)           # valid private-looking prefix, never completed
    time.sleep(1.2)                  # past the 400 ms classification deadline
    tls.sendall(b"after")
    got = recv_records(tls, len(M0_PREFIX) + 5)
    if got != [len(M0_PREFIX), 5]:
        raise AssertionError("deadline replay grouping %r" % got)
    tls.close()
    rec = mock_for(26660, n)
    wait_for(lambda: rec["done"], "mock close")
    if rec["chunks"] != [len(M0_PREFIX), 5] or rec["data"] != M0_PREFIX + b"after":
        raise AssertionError("backend saw %r" % rec["chunks"])
    print("classification deadline replay: passed", flush=True)


def case_private():
    n = count(26660)
    apps = len(APP_CONNECTIONS)
    s = connect(26640)
    s.sendall(b"private-hello")
    s.settimeout(8)
    data = b""
    while len(data) < 13:
        chunk = s.recv(100)
        if not chunk:
            raise AssertionError("private session closed early")
        data += chunk
    if data != b"private-hello":
        raise AssertionError("private echo %r" % data)
    rec = mock_for(26660, n)
    wait_for(lambda: rec["done"], "backend retirement", 5)
    if rec["data"] != b"":
        raise AssertionError("private app bytes reached the backend")
    if len(APP_CONNECTIONS) != apps + 1:
        raise AssertionError("private child did not reach next")
    s.close()
    print("private with retired backend: passed", flush=True)


def case_mismatch():
    n = count(26661)
    apps = len(APP_CONNECTIONS)
    s = connect(26641)
    s.sendall(b"must-not-pass")
    expect_closed(s, "mismatch")
    rec = mock_for(26661, n)
    wait_for(lambda: rec["done"], "mock close")
    if rec["data"] != b"" or rec["chunks"]:
        raise AssertionError("inner bytes reached a backend with another leaf")
    time.sleep(0.3)
    if len(APP_CONNECTIONS) != apps:
        raise AssertionError("private child created despite mismatch")
    print("leaf mismatch: passed", flush=True)


def case_raw():
    n = count(26662)
    s = connect(26652)
    s.sendall(CR)
    if recv_exact(s, 19) != CC_SSL:
        raise AssertionError("raw pass CC changed")
    payload = b"raw-bytes-" + bytes(range(200))
    s.sendall(payload)
    if recv_exact(s, len(payload)) != payload:
        raise AssertionError("raw echo changed")
    s.close()
    rec = mock_for(26662, n)
    wait_for(lambda: rec["done"], "mock close")
    if rec["cr"] != CR or rec["data"] != payload:
        raise AssertionError("raw pass backend bytes differ")
    print("non-intercepted raw pass: passed", flush=True)


def case_delegate_malformed():
    """Input without a valid TPKT header (a TLS ClientHello with no X.224)
    is delegated to the backend with every byte preserved; standalone mode still closes."""
    blob = bytes([0x16, 0x03, 0x01, 0x00, 0x2a]) + bytes(range(1, 60))
    n = count(26662)
    s = connect(26652)
    s.sendall(blob[:3])               # header split across reads
    time.sleep(0.2)
    s.sendall(blob[3:])
    if recv_exact(s, 19) != CC_SSL:    # the raw mock backend answers its first 19 bytes with its CC
        raise AssertionError("delegated input: backend answer missing")
    rest = blob[19:]
    if recv_exact(s, len(rest)) != rest:
        raise AssertionError("delegated input: echo differs")
    s.close()
    rec = mock_for(26662, n)
    wait_for(lambda: rec["done"], "mock close")
    if rec["cr"] != blob[:19] or rec["data"] != rest:
        raise AssertionError("delegated input: backend did not receive every byte in order")
    s = connect(26655)                 # standalone: no Windows to delegate to
    s.sendall(blob)
    expect_closed(s, "standalone malformed prelude")
    print("malformed prelude delegation: passed", flush=True)


def case_unreachable():
    apps = len(APP_CONNECTIONS)
    s = connect(26643)
    s.sendall(b"nobody-home")
    expect_closed(s, "unreachable private")
    s = connect(26653)
    s.sendall(CR)
    expect_closed(s, "unreachable ordinary")
    time.sleep(0.3)
    if len(APP_CONNECTIONS) != apps:
        raise AssertionError("private child created without a backend")
    print("backend unreachable: passed", flush=True)


M0 = bytes.fromhex(
    "3065a003020106a15e305c305aa058045657575244503030310101000001020304"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "000040000000" + "00" * 32)
FORGED = M0                                     # canonical shape, zero proof: never a valid proof
BADVER = M0.replace(bytes.fromhex("30303101010000"), bytes.fromhex("30303101020000"), 1)
assert BADVER != M0
OVERSIZE = bytes.fromhex("30822000") + bytes(range(251)) * 20   # declares 8192, cap is 4096


def open_tls(port):
    s = connect(port)
    s.sendall(CR)
    recv_exact(s, 19)
    return tls_client(s)


def expect_silent_close(tls, what, timeout=6):
    """No application byte of any kind may come back; only EOF/reset/alert."""
    tls.settimeout(timeout)
    try:
        data = tls.recv(4096)
    except (ConnectionResetError, ssl.SSLError, socket.timeout) as exc:
        if isinstance(exc, socket.timeout):
            raise AssertionError(what + ": not closed")
        return
    if data:
        raise AssertionError(what + ": private-looking response bytes " + repr(data[:16]))


def case_backend_connect_deadline():
    n = count(26663)
    s = connect(26656)
    s.sendall(CR)
    start = time.monotonic()
    expect_closed(s, "backend connect deadline", 4)
    elapsed = time.monotonic() - start
    if not 0.2 < elapsed < 3:
        raise AssertionError("backend-connect-deadline-ms not applied separately (%.2fs)" % elapsed)
    rec = mock_for(26663, n)
    wait_for(lambda: rec["eof"], "silent backend released")
    print("backend connect deadline: passed (%.2fs)" % elapsed, flush=True)


def case_precommit_pressure():
    """Backend TLS is slow. At 75% of precommit-entries the frontend pauses its reader (advisory
    pressure): the remaining records wait in the socket, nothing is lost, and once the backend is
    verified every record reaches it once, in order."""
    n = count(26664)
    tls = open_tls(26657)
    sent = b""
    for i in range(12):
        chunk = bytes([65 + i]) * 10
        tls.sendall(chunk)
        sent += chunk
        time.sleep(0.02)
    got = b""
    tls.settimeout(8)
    while len(got) < len(sent):
        chunk = tls.recv(65536)
        if not chunk:
            raise AssertionError("pressure case: closed before the echo completed")
        got += chunk
    if got != sent:
        raise AssertionError("pressure case: echo differs (loss or reorder)")
    tls.close()
    rec = mock_for(26664, n)
    wait_for(lambda: rec["done"], "slow backend released", 8)
    if rec["data"] != sent:
        raise AssertionError("pressure case: backend bytes differ")
    print("pre-commit pressure (pause at 75%, lossless replay): passed", flush=True)


def case_standalone_negative():
    for label, payload in (("forged proof", FORGED), ("unsupported version", BADVER), ("oversize candidate", OVERSIZE)):
        tls = open_tls(26655)
        tls.sendall(payload)
        expect_silent_close(tls, "standalone " + label)
    tls = open_tls(26655)
    tls.sendall(M0_PREFIX)           # incomplete candidate, then silence
    start = time.monotonic()
    expect_silent_close(tls, "standalone classification deadline", 4)
    if time.monotonic() - start > 3:
        raise AssertionError("standalone classification deadline not enforced")
    apps = len(APP_CONNECTIONS)
    s = connect(26644)               # real RdpClient with an unknown key id
    s.sendall(b"unknown-key")
    expect_closed(s, "unknown key id")
    time.sleep(0.3)
    if len(APP_CONNECTIONS) != apps:
        raise AssertionError("unknown key created a private child")
    print("standalone negative cases: passed", flush=True)


def case_fallback_negative():
    for label, payload in (("forged proof", FORGED), ("unsupported version", BADVER), ("oversize candidate", OVERSIZE)):
        n = count(26660)
        tls = open_tls(26650)
        tls.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = tls.recv(65536)
            if not chunk:
                raise AssertionError("fallback " + label + ": backend leg closed")
            got += chunk
        if got != payload:
            raise AssertionError("fallback " + label + ": echo differs")
        tls.close()
        rec = mock_for(26660, n)
        wait_for(lambda: rec["done"], "mock close")
        if rec["data"] != payload:
            raise AssertionError("fallback " + label + ": backend did not receive the exact replay")
    print("fallback negative cases: passed", flush=True)


def main():
    serve_app()
    serve_mock(26660, "server.crt", "server.key", CC_HYBRID_EX)
    serve_mock(26661, "other.crt", "other.key", CC_HYBRID_EX)
    serve_mock(26662, None, None, CC_SSL, raw=True)
    serve_mock(26663, None, None, None)
    serve_mock(26664, "server.crt", "server.key", CC_HYBRID_EX, delay=2.5)
    for case in (case_ordinary_bridge, case_deadline_replay, case_private,
                 case_mismatch, case_raw, case_delegate_malformed, case_unreachable,
                 case_standalone_negative, case_fallback_negative, case_backend_connect_deadline, case_precommit_pressure):
        case()
    print("rdp fallback probe passed", flush=True)


if __name__ == "__main__":
    main()
