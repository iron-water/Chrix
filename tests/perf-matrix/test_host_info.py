# SPDX-License-Identifier: GPL-2.0-or-later
"""Lightweight host_info collector tests; temporary files only, no real commands."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import host_info


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class HostInfoTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.base / "repo"
        self.root.mkdir()
        self.runtime = self.base / "runtime"
        self.assets_dir = self.base / "assets"
        self.assets_dir.mkdir()
        self.assets = self.assets_dir / "manifest.json"

    @staticmethod
    def fake_which(name):
        return {
            "clang": "C:/fake/bin/clang.exe",
            "dotnet": "C:/fake/bin/dotnet.exe",
            "powercfg": "C:/fake/bin/powercfg.exe",
        }.get(name)

    @staticmethod
    def fake_run(argv, cwd=None, timeout=None):
        executable = Path(str(argv[0])).name.lower()
        if executable.startswith("git"):
            if "rev-parse" in argv:
                return 0, "a" * 40 + "\n", "", None
            if "status" in argv:
                return 0, " M tracked.py\n?? untracked.py\n", "", None
        if "clang" in executable:
            return 0, "clang version 22.0.0 (fake)\nTarget: fake-target\n", "", None
        if "dotnet" in executable:
            return 0, "11.0.100\n", "", None
        if "powercfg" in executable:
            return (
                0,
                "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced)\n",
                "",
                None,
            )
        raise AssertionError(f"unexpected command: {argv!r}")

    def test_collects_fake_manifest_assets_and_runtime_digests(self):
        initrd_bytes = b"fake initrd bytes"
        initrd_sha = sha256_bytes(initrd_bytes)
        manifest_bytes = json.dumps(
            {
                "Version": 1,
                "Architecture": "amd64",
                "Initrd": "virtio.cpio",
                "InitrdSha": initrd_sha,
                "Root": "ubuntu.squashfs",
                "RootSha": "0" * 64,
                "Blank": "blank-overlay.ext4",
                "BlankSha": "0" * 64,
            }
        ).encode("utf-8")
        self.assets.write_bytes(manifest_bytes)
        (self.assets_dir / "virtio.cpio").write_bytes(initrd_bytes)

        (self.runtime / "x64").mkdir(parents=True)
        (self.runtime / "worker").mkdir()
        kernel_bytes = b"fake kernel dll"
        aot_bytes = b"fake x64 aot dll"
        worker_aot_bytes = b"fake worker aot dll"
        (self.runtime / "x64" / "chrix-kernel.dll").write_bytes(kernel_bytes)
        (self.runtime / "x64" / "chrix-aot.dll").write_bytes(aot_bytes)
        (self.runtime / "worker" / "chrix-aot.dll").write_bytes(worker_aot_bytes)

        with patch.object(host_info, "_which", side_effect=self.fake_which), patch.object(
            host_info, "_run_command", side_effect=self.fake_run
        ):
            result = host_info.collect_environment(self.root, self.runtime, self.assets)

        # Must be strictly JSON serializable with no Path/environment objects.
        round_trip = json.loads(json.dumps(result))
        self.assertEqual(round_trip, result)
        self.assertEqual(result["schema"], 1)
        self.assertTrue(result["collectedAt"].endswith("Z"))

        self.assertEqual(result["commit"], "a" * 40)
        self.assertIs(result["gitDirty"], True)
        self.assertEqual(result["gitDirtyCount"], 2)
        self.assertIsNone(result["gitMissingReason"])

        self.assertEqual(result["clang"]["path"], "C:/fake/bin/clang.exe")
        self.assertEqual(result["clang"]["version"], "clang version 22.0.0 (fake)")
        self.assertIsNone(result["clang"]["missingReason"])
        self.assertEqual(result["dotnet"]["path"], "C:/fake/bin/dotnet.exe")
        self.assertEqual(result["dotnet"]["version"], "11.0.100")
        self.assertIsNone(result["dotnet"]["missingReason"])

        self.assertEqual(
            result["powerPlan"],
            {
                "guid": "381b4222-f694-41f0-9685-ff5bb260df2e",
                "name": "Balanced",
                "source": "powercfg",
                "missingReason": None,
            },
        )

        self.assertEqual(result["assetsManifest"]["path"], str(self.assets))
        self.assertTrue(result["assetsManifest"]["exists"])
        self.assertEqual(result["assetsManifest"]["sha256"], sha256_bytes(manifest_bytes))
        self.assertIsNone(result["assetsManifest"]["missingReason"])

        self.assertEqual(result["initrd"]["path"], str(self.assets_dir / "virtio.cpio"))
        self.assertTrue(result["initrd"]["exists"])
        self.assertEqual(result["initrd"]["sha256"], initrd_sha)
        self.assertEqual(result["initrd"]["declaredSha256"], initrd_sha)
        self.assertIs(result["initrd"]["matchesManifest"], True)
        self.assertIsNone(result["initrd"]["missingReason"])

        self.assertEqual(
            result["kernel"]["path"], str(self.runtime / "x64" / "chrix-kernel.dll")
        )
        self.assertTrue(result["kernel"]["exists"])
        self.assertEqual(result["kernel"]["sha256"], sha256_bytes(kernel_bytes))
        self.assertIsNone(result["kernel"]["missingReason"])
        self.assertEqual(
            result["kernel"]["candidates"],
            [
                {"path": str(self.runtime / "x64" / "chrix-kernel.dll"), "exists": True},
                {"path": str(self.runtime / "worker" / "chrix-kernel.dll"), "exists": False},
                {"path": str(self.runtime / "chrix-kernel.dll"), "exists": False},
            ],
        )

        self.assertEqual(
            result["aotDll"]["path"], str(self.runtime / "x64" / "chrix-aot.dll")
        )
        self.assertEqual(result["aotDll"]["sha256"], sha256_bytes(aot_bytes))
        self.assertTrue(result["aotDll"]["exists"])
        self.assertIsNone(result["aotDll"]["missingReason"])
        self.assertEqual(
            result["workerAotDll"]["path"], str(self.runtime / "worker" / "chrix-aot.dll")
        )
        self.assertEqual(result["workerAotDll"]["sha256"], sha256_bytes(worker_aot_bytes))
        self.assertTrue(result["workerAotDll"]["exists"])

        # Host-only sections must always be present and JSON-safe.
        self.assertEqual(
            set(result["windowsBuild"]), {"version", "build", "release", "missingReason"}
        )
        self.assertEqual(
            set(result["cpu"]),
            {
                "model",
                "logicalCount",
                "processAffinityMask",
                "processAffinityCount",
                "systemAffinityMask",
                "systemAffinityCount",
                "missingReason",
            },
        )
        if os.name == "nt":
            self.assertIsInstance(result["windowsBuild"]["build"], int)
            self.assertIsInstance(result["cpu"]["logicalCount"], int)
            self.assertTrue(result["cpu"]["processAffinityMask"].startswith("0x"))
            self.assertGreater(result["cpu"]["processAffinityCount"], 0)

    def test_missing_prerequisites_return_none_with_reasons(self):
        missing_root = self.base / "missing-root"
        missing_runtime = self.base / "missing-runtime"
        missing_assets = self.base / "missing-assets" / "manifest.json"

        with patch.object(host_info, "_which", return_value=None), patch.object(
            host_info, "_run_command", return_value=(None, "", "", "executable not found")
        ), patch.object(
            host_info,
            "_power_plan_from_registry",
            return_value=(None, None, "registry unavailable"),
        ):
            result = host_info.collect_environment(
                missing_root, missing_runtime, missing_assets
            )

        json.dumps(result)  # Must not raise even when every prerequisite is absent.

        self.assertIsNone(result["commit"])
        self.assertIsNone(result["gitDirty"])
        self.assertIsNone(result["gitDirtyCount"])
        self.assertIn("executable not found", result["gitMissingReason"])

        self.assertIsNone(result["clang"]["path"])
        self.assertIsNone(result["clang"]["version"])
        self.assertIn("not found", result["clang"]["missingReason"])
        self.assertIsNone(result["dotnet"]["path"])
        self.assertIsNone(result["dotnet"]["version"])
        self.assertIn("not found", result["dotnet"]["missingReason"])

        self.assertIsNone(result["powerPlan"]["guid"])
        self.assertIsNone(result["powerPlan"]["name"])
        self.assertIsNone(result["powerPlan"]["source"])
        self.assertIn("powercfg not found", result["powerPlan"]["missingReason"])
        self.assertIn("registry unavailable", result["powerPlan"]["missingReason"])

        self.assertEqual(result["assetsManifest"]["path"], str(missing_assets))
        self.assertFalse(result["assetsManifest"]["exists"])
        self.assertIsNone(result["assetsManifest"]["sha256"])
        self.assertEqual(result["assetsManifest"]["missingReason"], "manifest not found")

        self.assertIsNone(result["initrd"]["path"])
        self.assertFalse(result["initrd"]["exists"])
        self.assertIsNone(result["initrd"]["sha256"])
        self.assertIsNone(result["initrd"]["declaredSha256"])
        self.assertIsNone(result["initrd"]["matchesManifest"])
        self.assertEqual(result["initrd"]["missingReason"], "manifest not found")

        self.assertIsNone(result["kernel"]["path"])
        self.assertFalse(result["kernel"]["exists"])
        self.assertIsNone(result["kernel"]["sha256"])
        self.assertTrue(all(not c["exists"] for c in result["kernel"]["candidates"]))
        self.assertIn("not found", result["kernel"]["missingReason"])

        for key, relative in (
            ("aotDll", Path("x64") / "chrix-aot.dll"),
            ("workerAotDll", Path("worker") / "chrix-aot.dll"),
        ):
            with self.subTest(key=key):
                entry = result[key]
                self.assertEqual(entry["path"], str(missing_runtime / relative))
                self.assertFalse(entry["exists"])
                self.assertIsNone(entry["sha256"])
                self.assertEqual(entry["missingReason"], "file not found")

    def test_initrd_manifest_mismatch_is_reported_not_hidden(self):
        initrd_bytes = b"actual initrd bytes"
        declared = "0" * 64
        self.assets.write_text(
            json.dumps(
                {
                    "Version": 1,
                    "Initrd": "virtio.cpio",
                    "InitrdSha": declared,
                }
            ),
            encoding="utf-8",
        )
        (self.assets_dir / "virtio.cpio").write_bytes(initrd_bytes)

        with patch.object(host_info, "_which", return_value=None), patch.object(
            host_info, "_run_command", return_value=(None, "", "", "executable not found")
        ), patch.object(
            host_info, "_power_plan_from_registry", return_value=(None, None, None)
        ):
            result = host_info.collect_environment(
                self.root, self.runtime, self.assets
            )

        self.assertTrue(result["initrd"]["exists"])
        self.assertEqual(result["initrd"]["sha256"], sha256_bytes(initrd_bytes))
        self.assertEqual(result["initrd"]["declaredSha256"], declared)
        self.assertIs(result["initrd"]["matchesManifest"], False)
        self.assertIsNone(result["initrd"]["missingReason"])

    def test_invalid_or_incomplete_manifest_keeps_manifest_digest(self):
        raw = b"{not valid json"
        self.assets.write_bytes(raw)
        with patch.object(host_info, "_which", return_value=None), patch.object(
            host_info, "_run_command", return_value=(None, "", "", "executable not found")
        ), patch.object(
            host_info, "_power_plan_from_registry", return_value=(None, None, None)
        ):
            result = host_info.collect_environment(
                self.root, self.runtime, self.assets
            )
        self.assertTrue(result["assetsManifest"]["exists"])
        self.assertEqual(result["assetsManifest"]["sha256"], sha256_bytes(raw))
        self.assertIn("unreadable", result["assetsManifest"]["missingReason"])
        self.assertIsNone(result["initrd"]["path"])
        self.assertIn("manifest", result["initrd"]["missingReason"])

        # Valid JSON without Initrd: manifest is hashed, initrd is explicitly missing.
        raw = json.dumps({"Version": 1}).encode("utf-8")
        self.assets.write_bytes(raw)
        with patch.object(host_info, "_which", return_value=None), patch.object(
            host_info, "_run_command", return_value=(None, "", "", "executable not found")
        ), patch.object(
            host_info, "_power_plan_from_registry", return_value=(None, None, None)
        ):
            result = host_info.collect_environment(
                self.root, self.runtime, self.assets
            )
        self.assertEqual(result["assetsManifest"]["sha256"], sha256_bytes(raw))
        self.assertIsNone(result["assetsManifest"]["missingReason"])
        self.assertIsNone(result["initrd"]["path"])
        self.assertEqual(result["initrd"]["missingReason"], "manifest missing Initrd")

    def test_kernel_path_falls_back_to_worker_then_runtime_root(self):
        for relative in (
            Path("worker") / "chrix-kernel.dll",
            Path("chrix-kernel.dll"),
        ):
            with self.subTest(relative=relative):
                runtime = self.base / ("rt-" + relative.parts[0])
                (runtime / relative).parent.mkdir(parents=True, exist_ok=True)
                payload = b"kernel for " + str(relative).encode()
                (runtime / relative).write_bytes(payload)
                with patch.object(host_info, "_which", return_value=None), patch.object(
                    host_info, "_run_command", return_value=(None, "", "", "executable not found")
                ), patch.object(
                    host_info, "_power_plan_from_registry", return_value=(None, None, None)
                ):
                    result = host_info.collect_environment(
                        self.root, runtime, self.assets
                    )
                self.assertEqual(result["kernel"]["path"], str(runtime / relative))
                self.assertEqual(result["kernel"]["sha256"], sha256_bytes(payload))
                self.assertTrue(result["kernel"]["exists"])
                self.assertIsNone(result["kernel"]["missingReason"])
                existing = [c for c in result["kernel"]["candidates"] if c["exists"]]
                self.assertEqual(len(existing), 1)
                self.assertEqual(existing[0]["path"], str(runtime / relative))

    def test_command_timeout_missing_executable_and_trimmed_version(self):
        with patch.object(
            host_info.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["x"], timeout=5),
        ):
            self.assertEqual(
                host_info._run_command(["x"], timeout=5),
                (None, "", "", "timeout after 5s"),
            )
        with patch.object(
            host_info.subprocess, "run", side_effect=FileNotFoundError(2, "missing")
        ):
            self.assertEqual(
                host_info._run_command(["x"], timeout=5),
                (None, "", "", "executable not found"),
            )

        completed = subprocess.CompletedProcess(["x"], 0, "ok\n", "")
        with patch.object(
            host_info.subprocess, "run", return_value=completed
        ) as mocked_run:
            self.assertEqual(host_info._run_command(["x"]), (0, "ok\n", "", None))
            self.assertEqual(
                mocked_run.call_args.kwargs["timeout"],
                host_info.COMMAND_TIMEOUT_SECONDS,
            )

        long_line = "clang version 22.0.0 " + "x" * 300
        with patch.object(
            host_info,
            "_run_command",
            return_value=(0, "  " + long_line + "\nTarget: must-not-leak\n", "", None),
        ):
            info = host_info._collect_tool_version("clang", "C:/fake/clang.exe")
        self.assertEqual(len(info["version"]), host_info.MAX_TEXT)
        self.assertTrue(info["version"].startswith("clang version"))
        self.assertNotIn("Target", info["version"])
        self.assertNotIn("\n", info["version"])

        missing = host_info._collect_tool_version("clang", None)
        self.assertIsNone(missing["path"])
        self.assertIsNone(missing["version"])
        self.assertIn("not found", missing["missingReason"])


if __name__ == "__main__":
    unittest.main()
