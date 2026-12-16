#!/usr/bin/env python3
"""Portable artifact and release-result checks, without any native signing."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "artifact", Path(__file__).with_name("desktop-companion-artifact.py"))
ARTIFACT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARTIFACT)


class ArtifactTests(unittest.TestCase):
    def test_pilot_archive_and_metadata_never_overwrite_normal_artifact(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            root.mkdir()
            (root / "synthetic").write_bytes(b"synthetic executable")
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            normal = ARTIFACT.package(root, evidence, "macos", "revision", False)
            original = normal.read_bytes()
            metadata = (evidence / "artifact.json").read_bytes()
            pilot = ARTIFACT.package(root, evidence, "macos", "revision", False, True)
            self.assertNotEqual(normal, pilot)
            self.assertEqual(normal.read_bytes(), original)
            self.assertEqual((evidence / "artifact.json").read_bytes(), metadata)
            pilot_metadata = json.loads((evidence / "pilot-artifact.json").read_text())
            self.assertTrue(pilot_metadata["disposable_test_only"])
            self.assertEqual(pilot_metadata["requested_build_flags"], {
                "dart_define": "COMPANION_DISPOSABLE_PILOT=true",
                "swift_condition": "COMPANION_DISPOSABLE_PILOT"})
            self.assertNotIn("dart_define", pilot_metadata)
            self.assertNotIn("swift_condition", pilot_metadata)
            with tarfile.open(pilot) as source:
                self.assertIn("companion_disposable_pilot.app/synthetic", source.getnames())
            with self.assertRaises(ValueError):
                ARTIFACT.package(root, evidence, "linux", "revision", False, True)

    def test_macos_archive_is_arm64_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            root.mkdir()
            (root / "synthetic").write_bytes(b"synthetic executable")
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            arm = ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="arm64")
            self.assertEqual(arm.name, "companion-macos-arm64-development.tar.gz")
            self.assertEqual((evidence / f"{arm.name}.sha256").read_text().split(), [ARTIFACT.digest(arm), arm.name])
            self.assertEqual(json.loads((evidence / "artifact.json").read_text())["archive"], arm.name)
            # Intel (x86_64) macOS is no longer supported or built: no archive is
            # produced, and the arm64 evidence is left as it was.
            with self.assertRaisesRegex(ValueError, r"Intel \(x86_64\) macOS is no longer supported"):
                ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="x86_64")
            self.assertFalse((evidence / "companion-macos-x86_64-development.tar.gz").exists())
            self.assertEqual(json.loads((evidence / "artifact.json").read_text())["archive"], arm.name)
            # Platforms published once keep their established names.
            self.assertEqual(ARTIFACT.package(root, evidence, "linux", "revision", False).name,
                             "companion-linux-development.tar.gz")
            with self.assertRaises(ValueError):
                ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="aarch64")

    def test_developer_id_archives_are_named_and_record_their_signing(self):
        record = {"kind": "developer-id", "team_id": "9884BZY594", "notarized": True}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            root.mkdir()
            (root / "synthetic").write_bytes(b"synthetic executable")
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            archive = ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="arm64", variant="notarized", signing=record)
            self.assertEqual(archive.name, "companion-macos-arm64-notarized.tar.gz")
            self.assertEqual(json.loads((evidence / "artifact.json").read_text())["signing"], record)
            signed = ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="arm64", variant="signed", signing={**record, "notarized": False})
            self.assertEqual(signed.name, "companion-macos-arm64-signed.tar.gz")
            development = ARTIFACT.package(root, evidence, "macos", "revision", False, architecture="arm64")
            self.assertNotIn("signing", json.loads((evidence / "artifact.json").read_text()))
            self.assertEqual(development.name, "companion-macos-arm64-development.tar.gz")
            for kwargs in [dict(platform="linux", variant="signed", signing=record), dict(platform="macos", variant="signed", signing=None),
                           dict(platform="macos", variant="development", signing=record), dict(platform="macos", variant="release", signing=record)]:
                with self.assertRaises(ValueError, msg=kwargs):
                    ARTIFACT.package(root, evidence, kwargs["platform"], "revision", False, variant=kwargs["variant"], signing=kwargs["signing"])
            with self.assertRaises(ValueError):
                ARTIFACT.package(root, evidence, "macos", "revision", False, True, variant="notarized", signing=record)

    def test_archive_preserves_executable_and_framework_link(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            evidence = Path(temporary) / "evidence"
            binary = root / "Contents/MacOS/companion_slice"
            binary.parent.mkdir(parents=True)
            evidence.mkdir()
            binary.write_bytes(b"synthetic executable")
            binary.chmod(0o755)
            framework = root / "Contents/Frameworks/Example.framework/Versions"
            (framework / "A").mkdir(parents=True)
            (framework / "A/Example").write_bytes(b"synthetic framework")
            # Windows bundles do not contain framework links. macOS/Linux must
            # exercise the symlink preservation rather than silently skip it.
            if os.name != "nt":
                (framework / "Current").symlink_to("A", target_is_directory=True)
            archive = ARTIFACT.package(root, evidence, "macos", "test-revision", False)
            with tarfile.open(archive) as source:
                member = source.getmember("companion_slice.app/Contents/MacOS/companion_slice")
                if os.name != "nt":
                    self.assertTrue(member.mode & 0o111)
                if os.name != "nt":
                    link = source.getmember("companion_slice.app/Contents/Frameworks/Example.framework/Versions/Current")
                    self.assertTrue(link.issym())
                    self.assertEqual(link.linkname, "A")
            metadata = json.loads((evidence / "artifact.json").read_text())
            self.assertEqual(metadata["sha256"], ARTIFACT.digest(archive))
            self.assertEqual(metadata["source_revision"], "test-revision")
            self.assertTrue(metadata["extraction_verified"])
            self.assertFalse(metadata["source_dirty"])

    def test_success_requires_runtime_marker_and_zero_exit(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary)
            for code, stdout, passes in [
                (0, b"", False), (1, b"COMPANION_RELEASE_SMOKE_OK\n", False),
                (0, b"COMPANION_RELEASE_SMOKE_OK\n", True),
            ]:
                result = subprocess.CompletedProcess([], code, stdout, b"")
                with patch.object(ARTIFACT.subprocess, "run", return_value=result):
                    if passes:
                        ARTIFACT.smoke(Path("synthetic"), evidence)
                    else:
                        with self.assertRaises(RuntimeError):
                            ARTIFACT.smoke(Path("synthetic"), evidence)

    def test_windows_result_file_is_required_without_console_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary)
            def run(_command, **options):
                Path(options["env"]["COMPANION_RELEASE_RESULT"]).write_bytes(b"COMPANION_RELEASE_SMOKE_OK\n")
                return subprocess.CompletedProcess([], 0, b"", b"")
            with patch.object(ARTIFACT.subprocess, "run", side_effect=run):
                ARTIFACT.smoke(Path("synthetic"), evidence, use_file=True)
            with patch.object(ARTIFACT.subprocess, "run",
                              return_value=subprocess.CompletedProcess([], 0, b"", b"")):
                with self.assertRaises(RuntimeError):
                    ARTIFACT.smoke(Path("synthetic"), evidence, use_file=True)

    def test_timeout_fails_and_preserves_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary)
            with patch.object(ARTIFACT.subprocess, "run",
                              side_effect=subprocess.TimeoutExpired([], 60, output=b"started\n")):
                with self.assertRaises(subprocess.TimeoutExpired):
                    ARTIFACT.smoke(Path("synthetic"), evidence)
            self.assertIn(b"timed out", (evidence / "release-smoke.log").read_bytes())
            self.assertFalse(json.loads((evidence / "release-smoke-result.json").read_text())["checks_passed"])

    @unittest.skipIf(os.name == "nt", "Windows bundles have no framework symlinks")
    def test_archive_rejects_external_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            root.mkdir()
            (root / "outside").symlink_to(root.parent, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "external symlink"):
                ARTIFACT.inventory(root)

    def test_extraction_mismatch_names_the_changed_members(self):
        expected = {".": {"mode": 0o755, "kind": "directory"},
                    "a": {"mode": 0o644, "kind": "file", "sha256": "1"},
                    "link": {"kind": "symlink", "target": "a"},
                    "gone": {"mode": 0o644, "kind": "file", "sha256": "2"}}
        actual = {".": {"mode": 0o755, "kind": "directory"},
                  "a": {"mode": 0o644, "kind": "file", "sha256": "9"},
                  "link": {"kind": "symlink", "target": "b"},
                  "new": {"mode": 0o600, "kind": "file", "sha256": "3"}}
        text = ARTIFACT.inventory_differences(expected, actual)
        self.assertTrue(text.startswith("4 member(s) differ: "), text)
        self.assertIn("a: sha256 '1' -> '9'", text)
        self.assertIn("link: target 'a' -> 'b'", text)
        self.assertIn("gone: missing after extraction", text)
        self.assertIn("new: only after extraction", text)
        self.assertNotIn(".:", text)
        many = {str(n): {"mode": 0o644} for n in range(25)}
        self.assertIn("... and 5 more", ARTIFACT.inventory_differences(many, {}))

    @unittest.skipIf(os.name == "nt", "Windows bundles have no framework symlinks")
    def test_extraction_under_a_stricter_umask_keeps_symlinks_equal(self):
        # tarfile sets file and directory modes but creates symlinks with the
        # umask's mode; a link's mode is not used for access (v0.7.3 release).
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "app"
            evidence = Path(temporary) / "evidence"
            binary = root / "Contents/MacOS/companion_slice"
            binary.parent.mkdir(parents=True)
            evidence.mkdir()
            binary.write_bytes(b"synthetic executable")
            binary.chmod(0o755)
            versions = root / "Contents/Frameworks/Example.framework/Versions"
            (versions / "A").mkdir(parents=True)
            (versions / "Current").symlink_to("A", target_is_directory=True)
            if hasattr(os, "lchmod"):
                os.lchmod(versions / "Current", 0o755)
            previous = os.umask(0o077)
            try:
                ARTIFACT.package(root, evidence, "macos", "test-revision", False)
            finally:
                os.umask(previous)
            self.assertNotIn("mode", ARTIFACT.inventory(root)["Contents/Frameworks/Example.framework/Versions/Current"])

    def test_package_reports_what_extraction_changed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "bundle"
            root.mkdir()
            (root / "a").write_text("x")
            before = format(ARTIFACT.inventory(root)["a"]["mode"], "o")  # 644 here, 666 on Windows
            evidence = Path(temporary) / "evidence"
            evidence.mkdir()
            real = ARTIFACT.inventory
            calls = []

            def changed(path):
                result = real(path)
                calls.append(path)
                if len(calls) == 2:
                    result["a"]["mode"] = 0o600
                return result

            with patch.object(ARTIFACT, "inventory", changed):
                with self.assertRaisesRegex(RuntimeError, rf"changed bundle content or metadata: 1 member\(s\) differ: a: mode {before} -> 600"):
                    ARTIFACT.package(root, evidence, "linux", "r", False)


if __name__ == "__main__":
    unittest.main()
