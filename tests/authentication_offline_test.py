#!/usr/bin/env python3
"""CTest waterwall.authentication_offline, using only private temporary files.

Each command launches the production maintenance executable independently.
Reading the next result therefore requires a successful store reopen. Synthetic
accounts verify preservation of stopped edits, first use, counters and identity.
The two-location test separately exercises exclusion against a running server.
"""

import fcntl
import hashlib
import json
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys
import tempfile
import unittest


EXE = Path(sys.argv.pop(1)).resolve()
MAX = str(2**64 - 1)
PASSWORD = "SYNTHETIC_OFFLINE_SECRET"


def journal_record(**fields):
    """Encode the commit suffix independently, without a running producer."""
    data = json.dumps(fields, separators=(",", ":")).encode()
    header = struct.pack(">4sII", b"WWJ1", len(data), len(data) ^ 0xffffffff)
    return header + hashlib.sha256(data).digest() + data


def refuse_file_growth():
    # Restrict only this child. An ordinary write refusal exercises cleanup
    # even as root, while the JSON response can still use its output pipe.
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


class MaintenanceTest(unittest.TestCase):
    def setUp(self):
        storage = tempfile.TemporaryDirectory()
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name)
        self.primary = self.root / "accounts.json"

    def run_bytes(self, data, error=None, args=(), preexec_fn=None):
        result = subprocess.run([EXE, *args], input=data, capture_output=True, timeout=5, cwd=self.root,
                                preexec_fn=preexec_fn)
        self.assertNotIn(PASSWORD.encode(), result.stdout + result.stderr)
        self.assertNotIn(str(self.root).encode(), result.stdout + result.stderr)
        self.assertLessEqual(len(result.stdout), 256 * 1024 + 1)
        self.assertEqual(result.returncode, 1 if error else 0, result.stdout)
        output = json.loads(result.stdout)
        if error:
            self.assertEqual(output, {"error": {"code": error}})
        else:
            self.assertRegex(output["lineage"], r"^[0-9a-f]{32}$")
            for key in ("commit_revision", "config_revision", "stats_revision", "total_users"):
                self.assertEqual(output[key], str(int(output[key])))
            self.assertEqual(output["edit_token"], output["lineage"] + format(int(output["commit_revision"]), "016x"))
        return output

    def invoke(self, operation, *, database=None, error=None, **fields):
        request = {"db_path": str(database or self.primary), "operation": operation, **fields}
        return self.run_bytes(json.dumps(request).encode(), error)

    def test_strict_input_and_exclusion(self):
        body = b'{"operation":"initialize","db_path":"accounts.json"}'
        self.run_bytes(body, "invalid_request", args=("--unknown",))
        for data in (body + b"\0", body + b" {}", body + b" " * 65536,
                     body[:-1] + br',"operat\u0069on":"initialize"}',
                     body[:-1] + b',"unexpected":"' + PASSWORD.encode() + b'"}'):
            self.run_bytes(data, "invalid_request")
        self.assertFalse(self.primary.exists())
        empty = self.invoke("initialize")
        self.assertEqual(empty["total_users"], "0")
        self.invoke("initialize", error="initialization_failed")
        self.assertEqual(self.invoke("list-users"), dict(empty, users=[], next_cursor=None))
        # A first export must never occupy an as-yet absent recovery file.
        self.invoke("export", path=str(self.root) + "/./accounts.json.backup", error="export_failed")
        self.assertFalse(Path(str(self.primary) + ".backup").exists())
        self.invoke("list-users", limit=1.0, error="invalid_request")
        self.invoke("list-users", limit=101, error="invalid_request")
        self.invoke("list-users", cursor="short", error="invalid_cursor")
        self.invoke("create-user", id="1", password=PASSWORD, error="invalid_request")
        self.invoke("delete-user", id="01", if_match=empty["edit_token"], error="invalid_request")
        with Path(str(self.primary) + ".wal.lock").open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.invoke("validate", error="store_unavailable")
            self.invoke("create-user", id="1", password=PASSWORD, if_match=empty["edit_token"],
                        error="store_unavailable")
        self.assertEqual(self.invoke("validate"), empty)

    def test_refused_commit_preserves_primary(self):
        empty = self.invoke("initialize")
        before = self.primary.read_bytes()
        request = {"db_path": str(self.primary), "operation": "create-user", "id": "1",
                   "password": PASSWORD, "if_match": empty["edit_token"]}
        self.run_bytes(json.dumps(request).encode(), "save_failed", preexec_fn=refuse_file_growth)
        self.assertEqual(self.primary.read_bytes(), before)
        self.assertEqual(self.invoke("validate"), empty)

    def test_journal_only_change_invalidates_precondition(self):
        state = self.invoke("initialize")
        state = self.invoke("create-user", id="1", password=PASSWORD, if_match=state["edit_token"])
        revision = int(state["commit_revision"])
        first = self.invoke("get-user", id="1")
        primary = self.primary.read_bytes()
        epoch = "ef" * 32
        location = {"producer": "edge", "lineage": state["lineage"]}
        batch = {"epoch": epoch, "sequence": "1", "users": [
            {"id": "1", "membership": first["membership"], "up": "350", "down": "710", "first-usage-at-ms": "8"}
        ]}
        digest = hashlib.sha256(json.dumps(batch, separators=(",", ":")).encode()).hexdigest()
        suffix = journal_record(**location, commit=revision + 1, epoch=epoch)
        suffix += journal_record(**location, commit=revision + 2, at=10, digest=digest, batch=batch)
        journal = Path(str(self.primary) + ".wal")
        # A partial final record may be discarded, never the committed suffix.
        journal.write_bytes(suffix + b"WWJ1")
        self.invoke("reset-user-traffic", id="1", if_match=state["edit_token"], error="conflict")
        self.assertEqual(journal.read_bytes(), suffix)
        self.assertEqual(self.primary.read_bytes(), primary)
        current = self.invoke("get-user", id="1")
        self.assertEqual(current["user"]["usage"], {"u": "350", "d": "710"})
        self.assertEqual(current["commit_revision"], str(revision + 2))
        self.invoke("reset-user-traffic", id="1", if_match=current["edit_token"])
        backup = self.root / "backup"
        self.invoke("export", path=str(backup))
        checkpoints = json.loads(backup.read_bytes())["waterwall-store"]["producers"]
        self.assertEqual(len(checkpoints), 1)
        self.assertEqual(checkpoints[0]["digest"], digest)
        self.assertEqual(int(checkpoints[0]["sequence"]), 1)
        destination = self.root / "restored.json"
        self.invoke("restore", database=destination, path=str(backup))
        self.assertEqual(json.loads(destination.read_bytes())["waterwall-store"]["producers"], [])
        restored = self.invoke("get-user", database=destination, id="1")["user"]
        self.assertEqual(restored["usage"], {"u": "0", "d": "0"})
        self.assertEqual(restored["time"]["first_usage_at_ms"], "8")

    def test_preserve_balances_and_membership(self):
        source = self.root / "original.json"
        legacy = {"users": [{"id": MAX, "password": PASSWORD,
                             "stats": {"traffic": {"up": MAX, "down": 12}},
                             "time": {"created-at-ms": 0, "first-usage-at-ms": 5}}]}
        original = b"\xef\xbb\xbf" + json.dumps(legacy).encode() + b"\n"
        source.write_bytes(original)
        self.invoke("validate", database=source, error="import_required")
        imported = self.invoke("import", path=str(source))
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(self.invoke("validate"), imported)
        detail = self.invoke("get-user", id=MAX)
        self.assertEqual(detail["user"]["usage"], {"u": MAX, "d": "12"})
        self.assertEqual(detail["user"]["time"]["created_at_ms"], "0")
        self.assertNotIn("password", detail["user"])
        created = self.invoke("create-user", id="2", password=PASSWORD + "2", if_match=imported["edit_token"],
                              config={"name": "Second", "limit": {"traffic": {"total": MAX}}})
        self.assertEqual(int(created["commit_revision"]), int(imported["commit_revision"]) + 1)
        self.assertEqual(created["lineage"], imported["lineage"])
        self.invoke("create-user", id="3", password=PASSWORD, if_match=created["edit_token"],
                    error="credentials_exist")
        self.invoke("delete-user", id=MAX, if_match=imported["edit_token"], error="conflict")
        self.invoke("update-user", id=MAX, if_match=created["edit_token"], error="invalid_request",
                    patch={"usage": {"u": "0"}})
        self.assertEqual(self.invoke("validate"), created)

        page = self.invoke("list-users", limit=1)
        last = self.invoke("list-users", cursor=page["next_cursor"])
        self.assertIsNone(last["next_cursor"])
        self.assertEqual([u["id"] for u in page["users"] + last["users"]], [MAX, "2"])
        self.assertEqual(last["users"][0]["traffic_limit"]["total"], MAX)
        updated = self.invoke("update-user", id=MAX, if_match=created["edit_token"],
                              patch={"name": "Alïce", "enabled": False})
        self.invoke("list-users", cursor=page["next_cursor"], error="stale_cursor")
        changed = self.invoke("change-user-password", id=MAX, password=PASSWORD + "3",
                              if_match=updated["edit_token"])
        self.invoke("create-user", id="3", password=PASSWORD + "3", if_match=changed["edit_token"],
                    error="credentials_exist")
        edited = self.invoke("get-user", id=MAX)
        self.assertEqual(edited["user"]["name"], "Alïce")
        self.assertFalse(edited["user"]["enabled"])
        self.assertEqual(edited["user"]["usage"], detail["user"]["usage"])
        self.assertEqual(edited["membership"], detail["membership"])

        backup = self.root / "export"
        self.assertEqual(self.invoke("export", path=str(backup)), changed)
        self.assertEqual(backup.stat().st_mode & 0o077, 0)
        self.invoke("export", path=str(source), error="export_failed")
        self.assertEqual(source.read_bytes(), original)
        reset = self.invoke("reset-user-traffic", id=MAX, if_match=changed["edit_token"])
        self.assertEqual(int(reset["stats_revision"]), int(changed["stats_revision"]) + 1)
        account = self.invoke("get-user", id=MAX)["user"]
        self.assertEqual(account["usage"], {"u": "0", "d": "0"})
        self.assertEqual(account["time"]["first_usage_at_ms"], "5")
        deleted = self.invoke("delete-user", id=MAX, if_match=reset["edit_token"])
        self.invoke("get-user", id=MAX, error="not_found")
        self.invoke("create-user", id=MAX, if_match=deleted["edit_token"], password=PASSWORD + "4")
        self.assertNotEqual(self.invoke("get-user", id=MAX)["membership"], detail["membership"])

        self.invoke("restore", path=str(backup), error="initialization_failed")
        for index, content in enumerate((original, backup.read_bytes()[:-12],
                                         backup.read_bytes().replace(PASSWORD.encode(), b"X" * len(PASSWORD)))):
            damaged = self.root / "damaged"
            damaged.write_bytes(content)
            target = self.root / f"bad-{index}.json"
            self.invoke("restore", path=str(damaged), database=target, error="initialization_failed")
            self.assertFalse(target.exists())
            self.invoke("initialize", database=target)
        target = self.root / "restored.json"
        restored = self.invoke("restore", path=str(backup), database=target)
        self.assertNotEqual(restored["lineage"], imported["lineage"])
        self.assertEqual(self.invoke("get-user", database=target, id=MAX)["user"], edited["user"])
        self.invoke("delete-user", database=target, id=MAX, if_match=changed["edit_token"], error="conflict")
        self.assertEqual(source.read_bytes(), original)

    def test_large_records_are_bounded(self):
        source = self.root / "large.json"
        source.write_text(json.dumps({"id": 1, "password": PASSWORD, "notes": "x" * 262144}))
        self.invoke("import", path=str(source))
        self.invoke("get-user", id="1", error="record_too_large")
        self.assertEqual(self.invoke("list-users")["users"][0]["id"], "1")


if __name__ == "__main__":
    unittest.main()
