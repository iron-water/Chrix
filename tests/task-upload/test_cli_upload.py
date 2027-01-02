#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""End-to-end CLI test for managed upload effects (effect.request/decide/status/send).

Runs the real ``chrix task rpc`` CLI with a temporary CHRIX_HOME and a local
loopback mock receiver that speaks the LoopbackUploadReceiver framing. It never
touches an existing home, credential or network endpoint.

Integration prerequisites (see README.md):
  * product/Tasks/TaskUpload.cs wired from TaskService.Control for the four
    effect.* methods;
  * CHRIX_EFFECT_APPROVER_HASH forwarded by Client.Launch to the task daemon;
  * product built in Release (product/bin/Release/net11.0/chrix.dll or .exe).
Override the entry with CHRIX_TEST_ENTRY=<path to chrix.dll|chrix.exe>.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCES = {
    "S0": "SELECT subtotal - discount FROM orders ORDER BY id",
    "S1": "SELECT subtotal - COALESCE(discount, 0) FROM orders ORDER BY id",
    "S2": "SELECT CAST(subtotal - discount AS INTEGER) FROM orders ORDER BY id",
}
AUTH_ENV = "CHRIX_TASK_TOKEN"
APPROVER_ENV = "CHRIX_EFFECT_APPROVER_HASH"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_hex(text.encode("utf-8"))


def read_exact(stream: socket.socket, count: int):
    chunks = []
    remaining = count
    while remaining > 0:
        block = stream.recv(remaining)
        if not block:
            return None
        chunks.append(block)
        remaining -= len(block)
    return b"".join(chunks)


class LoopbackReceiver:
    """Loopback-only mock receiver matching Chrix's LoopbackUploadReceiver framing."""

    def __init__(self, name="release-storage", path="/release"):
        self.name = name
        self.path = path
        self.behavior = "accept"
        self.rejects = []
        self.received = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def target(self):
        return {"name": self.name, "host": "127.0.0.1", "port": self.port, "path": self.path}

    def deliveries(self, effect_id):
        with self.lock:
            return sum(1 for item in self.received if item["id"] == effect_id)

    def _accept(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(20)
            try:
                head_len = read_exact(conn, 4)
                if head_len is None:
                    return
                header_size = struct.unpack("<i", head_len)[0]
                if header_size <= 0 or header_size > 65536:
                    return
                header_bytes = read_exact(conn, header_size)
                if header_bytes is None:
                    return
                header = json.loads(header_bytes.decode("utf-8"))
                body_len = read_exact(conn, 4)
                if body_len is None:
                    return
                body_size = struct.unpack("<i", body_len)[0]
                if body_size < 0 or body_size > 256 * 1024 * 1024:
                    return
                body = read_exact(conn, body_size) if body_size else b""
                if body is None:
                    return
                effect_id = str(header.get("id") or "")
                valid = (
                    bool(effect_id)
                    and header.get("kind") == "upload"
                    and header.get("digest") == "sha256:" + sha256_hex(body)
                    and header.get("length") == len(body)
                    and header.get("target") == self.name
                    and header.get("path") == self.path
                )
                if not valid:
                    with self.lock:
                        self.rejects.append(effect_id or "invalid")
                    self._respond(conn, {"status": "rejected", "reason": "digest-or-target-mismatch"})
                    return
                if self.behavior == "reject":
                    with self.lock:
                        self.rejects.append(effect_id)
                    self._respond(conn, {"status": "rejected", "reason": "receiver-policy"})
                    return
                with self.lock:
                    self.received.append({
                        "id": effect_id,
                        "digest": header["digest"],
                        "length": len(body),
                        "target": self.name,
                        "path": self.path,
                        "body": body,
                    })
                self._respond(conn, {
                    "status": "delivered",
                    "id": effect_id,
                    "receipt": "rcpt_" + secrets.token_hex(8),
                    "bytes": len(body),
                })
            except (OSError, ValueError, json.JSONDecodeError):
                return

    @staticmethod
    def _respond(conn, payload):
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        conn.sendall(struct.pack("<i", len(data)) + data)

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


def find_entry():
    override = os.environ.get("CHRIX_TEST_ENTRY")
    if override:
        return Path(override)
    for name in ("chrix.dll", "chrix.exe"):
        candidate = ROOT / "product" / "bin" / "Release" / "net11.0" / name
        if candidate.exists():
            return candidate
    return None


class CliSession:
    def __init__(self, entry, home, agent_token, approver_secret, approver_hash=None):
        self.entry = entry
        self.home = home
        self.agent_token = agent_token
        self.approver_secret = approver_secret
        self.approver_hash = approver_hash if approver_hash is not None else sha256_text(approver_secret)
        self.task_id = "orders-" + secrets.token_hex(7)
        self.command = (
            ["dotnet", str(entry)] if entry.suffix.lower() == ".dll" else [str(entry)]
        ) + ["task", "rpc"]

    def env(self, token=None):
        env = dict(os.environ)
        env["CHRIX_HOME"] = self.home
        env["CHRIX_DAEMON_IDLE_SECONDS"] = "3"
        env[AUTH_ENV] = token if token is not None else self.agent_token
        if self.approver_hash is None:
            env.pop(APPROVER_ENV, None)
        else:
            env[APPROVER_ENV] = self.approver_hash
        return env

    def rpc(self, method, params, error=None, token=None):
        packet = json.dumps({"method": method, "params": params}, separators=(",", ":"))
        proc = subprocess.run(
            self.command, input=packet, text=True, capture_output=True,
            env=self.env(token), timeout=180,
        )
        self.last_process_output = proc.stdout + proc.stderr
        if self.agent_token not in (proc.stdout + proc.stderr) and self.approver_secret not in (proc.stdout + proc.stderr):
            pass
        else:
            raise AssertionError("plaintext credential leaked into CLI output")
        if not proc.stdout.strip():
            raise AssertionError(f"no stdout ({proc.returncode}): {proc.stderr[:512]}")
        response = json.loads(proc.stdout)
        if error is None:
            if response.get("ok") is not True or proc.returncode != 0:
                raise AssertionError(f"{method} failed: {response} / rc={proc.returncode} / {proc.stderr[:256]}")
            return response["result"]
        if response.get("ok") is not False:
            raise AssertionError(f"{method} unexpectedly succeeded: {response}")
        code = response.get("error", {}).get("code")
        if code != error:
            raise AssertionError(f"{method}: expected error {error}, got {code}: {response}")
        if proc.returncode == 0:
            raise AssertionError(f"{method}: error response must exit nonzero")
        return response

    def write(self, view, key, **fields):
        params = {
            "taskId": self.task_id,
            "requestId": key,
            "leaseEpoch": view["leaseEpoch"],
            "expectedRevision": view["revision"],
        }
        params.update(fields)
        return params

    def capture_artifact(self):
        """Run the real host-fixture task flow and return (compare_result, artifactId)."""
        run = self.rpc("task.run", {
            "taskId": self.task_id, "requestId": "start", "runtime": "host-fixture",
            "dataBaseline": "D0", "maxExecutions": 4, "checkRef": "prices-v1", "ttlSeconds": 300,
        })
        capture = self.rpc("case.capture", self.write(
            run, "capture", caseId="orders-null", executionId=run["executionId"]))
        compare = self.rpc("case.compare", self.write(
            capture, "compare", caseId="orders-null", checkRef="prices-v1", dataBaseline="D0",
            vary=["source"], candidates=["S1", "S2"], maxExecutions=3))
        passed = [trial for trial in compare["trials"] if trial["result"] == "passed"]
        if len(passed) != 1 or "artifactId" not in passed[0]:
            raise AssertionError(f"unexpected comparison result: {compare}")
        return compare, passed[0]["artifactId"]


class CliUploadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entry = find_entry()
        if cls.entry is None:
            raise unittest.SkipTest("product Release build not found; build product/Chrix.csproj first")
        cls.receiver = LoopbackReceiver()

    @classmethod
    def tearDownClass(cls):
        cls.receiver.close()

    def setUp(self):
        self.home = tempfile.TemporaryDirectory(prefix="chrix-task-upload-cli-")
        self.agent_token = secrets.token_hex(32)
        self.approver_secret = "approver-" + secrets.token_hex(32)
        self.cli = CliSession(self.entry, self.home.name, self.agent_token, self.approver_secret)

    def tearDown(self):
        for _ in range(20):
            try:
                self.home.cleanup()
                break
            except OSError:
                time.sleep(0.25)

    def test_upload_end_to_end(self):
        cli = self.cli
        compare, artifact_id = cli.capture_artifact()
        expected = SOURCES["S1"].encode("utf-8")
        expected_digest = "sha256:" + sha256_hex(expected)

        # Real egress is refused: only loopback mock receiver targets are accepted.
        for host in ("example.com", "10.0.0.8", "192.168.1.5"):
            cli.rpc("effect.request", cli.write(
                compare, f"remote-{host.replace('.', '-')}", artifactId=artifact_id,
                target={"name": "remote", "host": host, "port": 443, "path": "/upload"},
                ttlSeconds=60), error="nonLoopbackTarget")
        cli.rpc("effect.request", cli.write(
            compare, "unknown-artifact", artifactId="patch-" + "0" * 32,
            target=self.receiver.target(), ttlSeconds=60), error="artifactNotFound")
        cli.rpc("effect.request", cli.write(
            compare, "bad-target-path", artifactId=artifact_id,
            target={"name": "release-storage", "host": "127.0.0.1", "port": self.receiver.port, "path": "relative"},
            ttlSeconds=60), error="invalidRequest")

        requested = cli.rpc("effect.request", cli.write(
            compare, "req-upload", artifactId=artifact_id, target=self.receiver.target(), ttlSeconds=120))
        effect_id = requested["effectId"]
        self.assertEqual(requested["status"], "requested")
        self.assertEqual(requested["digest"], expected_digest)
        self.assertEqual(requested["length"], len(expected))
        self.assertTrue(requested["approvalRequired"])
        self.assertTrue(effect_id.startswith("eff_"))

        # Write guard applies to all four methods, including effect.status.
        status = cli.rpc("effect.status", cli.write(requested, "status-1", effectId=effect_id))
        self.assertEqual(status["status"], "requested")
        self.assertEqual(status["effect"]["state"], "requested")
        missing_guard = cli.write(status, "status-no-guard", effectId=effect_id)
        del missing_guard["expectedRevision"]
        cli.rpc("effect.status", missing_guard, error="invalidRequest")
        cli.rpc("effect.status", dict(cli.write(status, "status-stale", effectId=effect_id),
                                      expectedRevision=status["revision"] - 1), error="changed")
        cli.rpc("effect.status", dict(cli.write(status, "status-lease", effectId=effect_id),
                                      leaseEpoch=status["leaseEpoch"] + 1), error="leaseChanged")

        # The Agent's own token cannot approve; the host approver credential is a
        # second RPC token whose hash is loaded read-only by task serve.
        cli.rpc("effect.decide", cli.write(
            status, "self-token", effectId=effect_id, decision="approve"), error="selfApprovalDenied")
        cli.rpc("effect.decide", cli.write(
            status, "wrong-token", effectId=effect_id, decision="approve"),
            error="accessDenied", token="wrong-" + self.approver_secret)
        cli.rpc("effect.decide", cli.write(
            status, "bad-decision", effectId=effect_id, decision="maybe"),
            error="invalidRequest", token=self.approver_secret)
        cli.rpc("effect.request", cli.write(
            status, "approver-as-owner", artifactId=artifact_id, target=self.receiver.target(), ttlSeconds=60),
            error="accessDenied", token=self.approver_secret)
        cli.rpc("effect.send", cli.write(status, "premature-send", effectId=effect_id), error="approvalRequired")
        self.assertEqual(self.receiver.deliveries(effect_id), 0)

        approved = cli.rpc("effect.decide", cli.write(
            status, "approve", effectId=effect_id, decision="approve",
            reason="reviewed patch"), token=self.approver_secret)
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["decidedBy"], "host-approver")
        self.assertNotEqual(approved["decidedBy"], hashlib.sha256(self.agent_token.encode()).hexdigest())
        self.assertEqual(approved["approval"]["state"], "pending")
        self.assertEqual(self.receiver.deliveries(effect_id), 0)

        # Stale guards are rejected before a single byte is sent.
        cli.rpc("effect.send", dict(cli.write(approved, "send-stale", effectId=effect_id),
                                   expectedRevision=approved["revision"] - 1), error="changed")
        cli.rpc("effect.send", dict(cli.write(approved, "send-lease", effectId=effect_id),
                                   leaseEpoch=approved["leaseEpoch"] + 1), error="leaseChanged")
        self.assertEqual(self.receiver.deliveries(effect_id), 0)

        sent = cli.rpc("effect.send", cli.write(approved, "send", effectId=effect_id))
        self.assertEqual(sent["status"], "delivered")
        self.assertTrue(sent["receipt"].startswith("rcpt_"))
        self.assertEqual(sent["transport"]["status"], "delivered")
        self.assertEqual(self.receiver.deliveries(effect_id), 1)
        received = self.receiver.received[-1]
        self.assertEqual(received["digest"], expected_digest)
        self.assertEqual(received["body"], expected)
        self.assertEqual(received["target"], "release-storage")
        self.assertEqual(received["path"], "/release")

        # A second send (new requestId) reports the factual state and never resends.
        again = cli.rpc("effect.send", cli.write(sent, "send-again", effectId=effect_id))
        self.assertEqual(again["status"], "delivered")
        self.assertEqual(again["receipt"], sent["receipt"])
        self.assertEqual(self.receiver.deliveries(effect_id), 1)

        # Denied requests never reach the receiver.
        denied_req = cli.rpc("effect.request", cli.write(
            again, "req-deny", artifactId=artifact_id, target=self.receiver.target(), ttlSeconds=120))
        denied_id = denied_req["effectId"]
        denied = cli.rpc("effect.decide", cli.write(
            denied_req, "deny", effectId=denied_id, decision="deny",
            reason="not for this task"), token=self.approver_secret)
        self.assertEqual(denied["status"], "denied")
        self.assertEqual(denied["decidedBy"], "host-approver")
        cli.rpc("effect.send", cli.write(denied, "send-denied", effectId=denied_id), error="approvalDenied")
        self.assertEqual(self.receiver.deliveries(denied_id), 0)

        listed = cli.rpc("effect.status", cli.write(denied, "status-all"))
        self.assertEqual(listed["status"], "ok")
        self.assertEqual(listed["count"], 2)
        states = {item["id"]: item["state"] for item in listed["effects"]}
        self.assertEqual(states[effect_id], "delivered")
        self.assertEqual(states[denied_id], "denied")

        # No plaintext credential is persisted anywhere under the test home.
        texts = []
        for path in Path(self.home.name).rglob("*"):
            if path.is_file():
                try:
                    texts.append(path.read_text(encoding="utf-8", errors="ignore"))
                except OSError:
                    pass
        joined = "\n".join(texts)
        self.assertNotIn(self.agent_token, joined)
        self.assertNotIn(self.approver_secret, joined)
        journal_path = Path(self.home.name) / ".tasks-v1" / cli.task_id / "journal.json"
        journal = journal_path.read_text(encoding="utf-8")
        self.assertNotIn("approverToken", journal)
        # The approver credential hash is never written into the task state (handover material).
        state_json = json.dumps(json.loads(journal).get("state", {}), separators=(",", ":"))
        self.assertNotIn(sha256_text(self.approver_secret), state_json)
        self.assertNotIn("approverToken", state_json)
        effects_log = journal_path.parent / "effects" / "effects.log"
        if effects_log.exists():
            effects_text = effects_log.read_text(encoding="utf-8", errors="ignore")
            self.assertNotIn(self.approver_secret, effects_text)
            self.assertNotIn(sha256_text(self.approver_secret), effects_text)
        self.assertEqual(self.receiver.deliveries(effect_id), 1)

    def test_configured_agent_hash_cannot_self_approve(self):
        # Misconfigured host hash that equals the agent token hash must fail closed.
        home = tempfile.TemporaryDirectory(prefix="chrix-task-upload-self-")
        try:
            agent_token = secrets.token_hex(32)
            approver_secret = "approver-" + secrets.token_hex(32)
            cli = CliSession(self.entry, home.name, agent_token, approver_secret,
                             approver_hash=sha256_text(agent_token))
            compare, artifact_id = cli.capture_artifact()
            requested = cli.rpc("effect.request", cli.write(
                compare, "req-self", artifactId=artifact_id, target=self.receiver.target(), ttlSeconds=60))
            effect_id = requested["effectId"]
            cli.rpc("effect.decide", cli.write(
                requested, "self", effectId=effect_id, decision="approve"),
                error="selfApprovalDenied")
            # Fail closed for every approver credential while the configured hash equals the owner hash.
            cli.rpc("effect.decide", cli.write(
                requested, "other", effectId=effect_id, decision="approve"),
                error="selfApprovalDenied", token=approver_secret)
            self.assertEqual(self.receiver.deliveries(effect_id), 0)
        finally:
            for _ in range(20):
                try:
                    home.cleanup()
                    break
                except OSError:
                    time.sleep(0.25)


if __name__ == "__main__":
    unittest.main(verbosity=2)
