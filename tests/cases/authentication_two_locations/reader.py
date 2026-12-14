"""Public feed client. Requires only the APIServer transport and its own read grant."""

import json
import re
import time

from api_server_probe import connect, exact, frame, require, response


PORT = 29380
TOKENS = {"seller": "12" * 32, "list-only": "34" * 32, "editor": "56" * 32}
FEED = "get-user-changes"
MAX_BODY = 256 * 1024
PRIVATE = ("password", "token", "digest", "secret", "if_match", "127.0.0.", "u:p",
           "neverexpose", "wireguard", "epoch", "sha256", "sha224", "uuid")


def unsigned(value):
    require(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value)
            and int(value) < 1 << 64, "invalid unsigned decimal string")
    return int(value)


def exchange(client, operation, body, *, expected_error=None, truncate=False):
    """Retry only reads definitively refused for contention. Never repeat an edit."""
    envelope = {"id": "probe", "selector": {"config": "central", "node": "accounts"},
                "auth": {"client": client, "token": TOKENS[client]}, "operation": operation,
                "content_type": "application/json", "body_encoding": "utf8", "body": json.dumps(body)}
    deadline = time.monotonic() + 5
    while True:
        with connect(PORT) as sock, sock.makefile("rb") as reader:
            sock.sendall(frame(envelope))
            if truncate:
                # Close after all but the last byte of a real gateway reply.
                length = int.from_bytes(exact(reader, 4), "big")
                require(1 < length <= 1024 * 1024, "invalid response length")
                try:
                    json.loads(exact(reader, length - 1))
                except json.JSONDecodeError:
                    return None
                raise AssertionError("partial response parsed as a complete read")
            reply = response(reader, envelope["id"])
        if reply["error"]:
            require(reply["result"] is None, "malformed gateway refusal")
            code, result = reply["error"]["code"], reply
        else:
            node = reply["result"]
            require(node["content_type"] == "application/json" and node["body_encoding"] == "utf8",
                    "unexpected API reply encoding")
            raw = node["body"]
            require(len(raw.encode()) <= MAX_BODY, "unbounded response")
            result = json.loads(raw)
            if operation == FEED:
                text = json.dumps(result).lower()
                require(all(sentinel not in text for sentinel in PRIVATE), "private field in public response")
            code = result["error"]["code"] if node["code"] else None
        if code == "busy" and operation in (FEED, "get-user", "list-users") and time.monotonic() < deadline:
            time.sleep(.015)
            continue
        require(code == expected_error, f"{operation} returned {code!r}, expected {expected_error!r}")
        return result


def page(**body):
    return exchange("seller", FEED, body)


def activity(upload=0, download=0, ips=0, connections=0):
    return {"upload_bytes_per_second": str(upload), "download_bytes_per_second": str(download),
            "connected_ips": str(ips), "active_connections": str(connections), "unknown_source_connections": "0"}


class Reader:
    """Install complete reads only. A partial response never moves the committed cursor."""

    def __init__(self, expected_sites=2):
        self.expected_sites = expected_sites
        self.cursor = None
        self.rows = {}
        self.coverage = None
        self.watermark = 0

    def poll(self):
        return self.install(page(cursor=self.cursor) if self.cursor else page())

    def install(self, first, *, repeat=False, drop_terminal=False):
        current = first
        mode = "delta" if self.cursor else "baseline"
        total = unsigned(first["total"])
        watermark = unsigned(first["watermark"])
        require(watermark >= self.watermark, "reader watermark went backwards")
        changes, pages = [], []
        while True:
            pages.append(current)
            require(current["mode"] == mode and unsigned(current["part"]) == len(pages)
                    and unsigned(current["total"]) == total
                    and unsigned(current["watermark"]) == watermark, "inconsistent multipart read")
            unsigned(current["server_time_ms"])
            unsigned(current["accounting_time_ms"])
            changes.extend(current["changes"])
            continuation = current["continuation"]
            if continuation is None:
                require(current["cursor"] and len(changes) == total, "truncated read")
                break
            require(current["cursor"] is None and current["changes"] and len(changes) < total,
                    "continuation advanced cursor or made no progress")
            if drop_terminal and len(changes) + 1 == total:
                exchange("seller", FEED, {"continuation": continuation}, truncate=True)
                require(self.cursor is None and not self.rows, "truncated baseline advanced the reader")
            current = page(continuation=continuation)
            if repeat:
                require(current == page(continuation=continuation), "continuation changed on redelivery")

        coverage = first["coverage"]
        require(unsigned(first["readers"]["active"]) <= 128 and
                unsigned(first["readers"]["bytes"]) <= 128 * 1024 * 1024,
                "multipart reader exceeded its aggregate retention budget")
        require(coverage["state"] in ("healthy", "partial", "missing", "stale", "disabled"),
                "unknown coverage")
        contributors = unsigned(coverage["contributing"])
        require(unsigned(coverage["expected"]) == self.expected_sites and contributors <= self.expected_sites,
                "unexpected coverage count")
        available = contributors != 0
        rows = self.rows.copy()
        if self.coverage and (unsigned(self.coverage["contributing"]) != 0) != available:
            # A complete window omits inactive accounts. Crossing the coverage
            # boundary changes the meaning of omission for every cached row.
            rows = {uid: {**row, "activity": activity() if available else None} for uid, row in rows.items()}
        changed = set()
        for change in changes:
            uid, generation = change["id"], change["membership"]
            require(unsigned(uid) and unsigned(generation), "missing membership identity")
            require((uid, generation) not in changed, "uncoalesced change")
            changed.add((uid, generation))
            kind = change["kind"]
            previous = rows.get(uid)
            if kind == "remove":
                # An entire membership may have come and gone since the
                # committed cursor. Apply a tombstone only to that exact key.
                require(mode == "delta" and set(change) == {"kind", "id", "membership"},
                        "invalid removal")
                if previous and previous["membership"] == generation:
                    del rows[uid]
                continue
            if kind == "metrics":
                require(previous and previous["membership"] == generation and "summary" not in change,
                        "metrics for unknown membership")
                summary = {**previous["summary"], "usage": change["usage"]}
            else:
                require(kind == "replace" and change["summary"]["id"] == uid, "missing profile")
                summary = change["summary"]
            require(type(change["eligible"]) is bool, "missing eligibility")
            for key in ("u", "d"):
                unsigned(change["usage"][key])
            require((change["activity"] is not None) == available, "incorrect null activity")
            if change["activity"] is not None:
                for key in ("upload_bytes_per_second", "download_bytes_per_second", "connected_ips",
                            "active_connections", "unknown_source_connections"):
                    unsigned(change["activity"][key])
            rows[uid] = {**change, "summary": summary}

        self.rows, self.watermark, self.cursor, self.coverage = rows, watermark, current["cursor"], coverage
        return pages
