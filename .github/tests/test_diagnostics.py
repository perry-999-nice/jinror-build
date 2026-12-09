"""Private diagnostic collection, real payload bytes, and scheduling regressions."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import unittest
from unittest import mock

import test_driver


PNG = b"\x89PNG\r\n\x1a\nsynthetic-layout"
UDID = test_driver.SIMULATOR_UDID


class DiagnosticsTests(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp
    arguments = test_driver.DriverTests.arguments
    invoke = test_driver.DriverTests.invoke
    unpack = test_driver.DriverTests.unpack

    def source(self):
        source = self.root / "source"
        (source / "build").mkdir(parents=True)
        return source

    def platform_output(self, command):
        values = {
            ("uname", "-s"): b"Darwin\n",
            ("uname", "-m"): b"x86_64\n",
            ("xcodebuild", "-version"): b"Xcode 16.4\nBuild version 16F6\n",
            ("swift", "--version"): b"Apple Swift version 6.1.2\nTarget: x86_64-apple-macosx15.0\n",
            ("python3", "--version"): b"Python 3.11.9\n",
            ("xcrun", "--sdk", "iphoneos", "--show-sdk-version"): b"18.5\n",
            ("xcrun", "--sdk", "iphonesimulator", "--show-sdk-version"): b"18.5\n",
            ("python3", "scripts/select-simulator.py"): ("platform=iOS Simulator,id=" + UDID + "\n").encode(),
        }
        if tuple(command) == ("xcrun", "simctl", "list", "devices", "--json"):
            return json.dumps({"devices": {"iOS 18.5": [
                {"name": "iPhone Fixture", "udid": UDID,
                 "state": getattr(self, "simulator_state", "Booted")},
            ]}}).encode()
        return values.get(tuple(command), b"")

    def execute(self, source, test_failure=False, summary_failure=False, erase_failure=False,
                failed_command=None, preview_name="certificate-dark-landscape.png",
                summary_output=None, container_output=None, simulator_state="Booted",
                state_payload=None, omit_preview=False, failed_command_returncode=23):
        home = self.root / "home"
        container = home / "Library/Developer/CoreSimulator/Devices" / UDID / "data/Containers/Data/Application/TEST-APP"
        previews = container / "tmp/JinrorLayoutPreviews"
        previews.mkdir(parents=True)
        if not omit_preview:
            (previews / preview_name).write_bytes(PNG)
        unrelated = home / "Library/Developer/CoreSimulator/Devices/OTHER/data/Containers/Data/Application/APP/tmp/JinrorLayoutPreviews"
        unrelated.mkdir(parents=True)
        (unrelated / "certificate-light-landscape.png").write_bytes(b"FOREIGN_DEVICE_PRIVATE")
        observed = []
        self.simulator_state = simulator_state
        public = io.StringIO()
        log = io.StringIO()
        manifest = {"status": "failure", "steps": []}

        def tools(command, **options):
            observed.append(list(command))
            output = self.platform_output(command)
            status = 0
            if command[:2] == ["xcodebuild", "test"]:
                result = source / "build/Tests.xcresult"
                (result / "Data").mkdir(parents=True)
                (result / "Info.plist").write_bytes(b"synthetic-bundle")
                (result / "Data/private").write_bytes(b"PRIVATE_XCTEST_DETAIL")
                status = 17 if test_failure else 0
            elif command[:5] == ["xcrun", "simctl", "list", "devices", "--json"]:
                output = state_payload if state_payload is not None else self.platform_output(command)
            elif command[:4] == ["xcrun", "simctl", "boot", UDID]:
                self.simulator_state = "Booted"
            elif command[:4] == ["xcrun", "simctl", "bootstatus", UDID, "-b"]:
                pass
            elif command[:3] == ["xcrun", "simctl", "get_app_container"]:
                self.assertEqual(command, ["xcrun", "simctl", "get_app_container", UDID, "app.jinror.iphone", "data"])
                self.assertTrue(previews.is_dir(), "preview location was queried after erase")
                output = container_output if container_output is not None else (str(container) + "\n").encode()
            elif command[:2] == ["xcrun", "xcresulttool"]:
                self.assertTrue(previews.is_dir(), "XCTest diagnostics were exported after erase")
                if summary_output is not None and "test-results" in command:
                    output = summary_output
                elif summary_failure or "test-results" in command:
                    status = 12
                    output = b"PRIVATE_EXPORT_ERROR\n"
                else:
                    self.assertIn("--legacy", command)
                    output = b'{"legacy":true,"private":"PRIVATE_JSON_DETAIL"}'
            elif command[:3] == ["xcrun", "simctl", "erase"]:
                status = 19 if erase_failure else 0
                if not status:
                    self.driver.shutil.rmtree(container)
            elif command == ["bash", "scripts/package-ipa.sh"]:
                (source / "build/Jinror.ipa").write_bytes(b"verified-fixture")
            if failed_command is not None and command == failed_command:
                status = failed_command_returncode
            if options.get("stdout") is not None and output:
                try:
                    options["stdout"].write(output)
                except TypeError:
                    options["stdout"].write(output.decode())
            return subprocess.CompletedProcess(command, status)

        error = None
        with mock.patch.object(self.driver.subprocess, "run", side_effect=tools), contextlib.redirect_stdout(public):
            try:
                self.driver.run_private(source, log, manifest, {**self.env, "HOME": str(home)})
                manifest["status"] = "success"
            except Exception as caught:
                error = caught
        return error, manifest, log, public.getvalue(), observed

    def test_success_and_failure_collect_selected_previews_and_summary_before_erase(self):
        for failure in (False, True):
            with self.subTest(failure=failure):
                # Each run has separate real directories; only external macOS commands are replaced.
                case = self.root / str(failure)
                case.mkdir()
                original_root = self.root
                self.root = case
                try:
                    source = self.source()
                    error, manifest, log, public, commands = self.execute(source, test_failure=failure)
                    if failure:
                        self.assertIsInstance(error, subprocess.CalledProcessError)
                    else:
                        self.assertIsNone(error)
                    self.assertTrue((source / "build/layout-previews/certificate-dark-landscape.png").is_file(), "selected preview was not collected")
                    self.assertEqual((source / "build/layout-previews/certificate-dark-landscape.png").read_bytes(), PNG)
                    self.assertFalse((source / "build/layout-previews/certificate-light-landscape.png").exists())
                    summary = json.loads((source / "build/test-diagnostics/results.json").read_bytes())
                    self.assertTrue(summary["legacy"])
                    erase = commands.index(["xcrun", "simctl", "erase", UDID])
                    self.assertLess(next(i for i, c in enumerate(commands) if c[:3] == ["xcrun", "simctl", "get_app_container"]), erase)
                    self.assertLess(max(i for i, c in enumerate(commands) if c[:2] == ["xcrun", "xcresulttool"]), erase)
                    self.assertNotIn("PRIVATE_", public)
                    self.assertIn("PRIVATE_EXPORT_ERROR", log.getvalue())
                finally:
                    self.root = original_root

    def test_shutdown_after_tests_is_booted_before_container_lookup(self):
        source = self.source()
        error, _, _, _, commands = self.execute(source, simulator_state="Shutdown")
        self.assertIsNone(error)
        state = ["xcrun", "simctl", "list", "devices", "--json"]
        boot = ["xcrun", "simctl", "boot", UDID]
        ready = ["xcrun", "simctl", "bootstatus", UDID, "-b"]
        container = ["xcrun", "simctl", "get_app_container", UDID, "app.jinror.iphone", "data"]
        self.assertLess(commands.index(state), commands.index(boot))
        self.assertLess(commands.index(boot), commands.index(ready))
        self.assertLess(commands.index(ready), commands.index(container))

    def test_already_booted_does_not_restart_selected_simulator(self):
        source = self.source()
        error, _, _, _, commands = self.execute(source, simulator_state="Booted")
        self.assertIsNone(error)
        self.assertNotIn(["xcrun", "simctl", "boot", UDID], commands)
        self.assertNotIn(["xcrun", "simctl", "bootstatus", UDID, "-b"], commands)

    def test_large_device_listing_still_selects_only_requested_simulator(self):
        source = self.source()
        devices = [
            {"name": f"Fixture Simulator {index}",
             "udid": f"00000000-0000-0000-0000-{index:012X}", "state": "Shutdown"}
            for index in range(120)
        ]
        devices.append({"name": "Selected iPhone", "udid": UDID, "state": "Booted"})
        payload = json.dumps({"devices": {"iOS 18.5": devices}}).encode()
        self.assertGreater(len(payload), 4096)
        error, _, _, _, commands = self.execute(source, state_payload=payload)
        self.assertIsNone(error)
        self.assertIn(["xcrun", "simctl", "list", "devices", "--json"], commands)
        self.assertIn(["xcrun", "simctl", "get_app_container", UDID,
                       "app.jinror.iphone", "data"], commands)

    def test_excessive_device_listing_is_rejected_and_simulator_is_erased(self):
        source = self.source()
        devices = [
            {"name": f"Fixture Simulator {index}",
             "udid": f"00000000-0000-0000-0000-{index:012X}", "state": "Shutdown"}
            for index in range(12000)
        ]
        devices.append({"name": "Selected iPhone", "udid": UDID, "state": "Booted"})
        payload = json.dumps({"devices": {"iOS 18.5": devices}}).encode()
        self.assertGreater(len(payload), 1024 * 1024)
        error, manifest, _, _, commands = self.execute(source, state_payload=payload)
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
        self.assertNotIn(["xcrun", "simctl", "get_app_container", UDID,
                          "app.jinror.iphone", "data"], commands)

    def test_already_shutdown_code_marks_cleanup_step_successful(self):
        source = self.source()
        error, manifest, _, _, commands = self.execute(
            source, failed_command=["xcrun", "simctl", "shutdown", UDID],
            failed_command_returncode=149)
        self.assertIsNone(error)
        steps = {item["name"]: item["status"] for item in manifest["steps"]}
        self.assertEqual(steps["simulator-shutdown"], "success")
        self.assertEqual(steps["simulator-erase"], "success")
        self.assertIn(["xcrun", "simctl", "shutdown", UDID], commands)

    def test_failed_boot_readiness_is_recorded_but_erase_remains_mandatory(self):
        source = self.source()
        error, manifest, log, public, commands = self.execute(
            source, simulator_state="Shutdown",
            failed_command=["xcrun", "simctl", "bootstatus", UDID, "-b"])
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
        self.assertTrue(manifest["preview_collection_failed"])
        self.assertIn("CalledProcessError", log.getvalue())
        self.assertNotIn("CalledProcessError", public)

    def test_real_shutdown_failure_is_not_suppressed_after_successful_tests(self):
        source = self.source()
        error, _, _, public, commands = self.execute(
            source, failed_command=["xcrun", "simctl", "shutdown", UDID])
        self.assertIsInstance(error, subprocess.CalledProcessError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
        self.assertNotIn("CalledProcessError", public)

    def test_missing_or_ambiguous_selected_state_is_rejected_without_wrong_device_lookup(self):
        for payload in (
                json.dumps({"devices": {"iOS 18.5": []}}).encode(),
                json.dumps({"devices": {"iOS 18.5": [
                    {"udid": UDID, "state": "Booted"},
                    {"udid": UDID, "state": "Shutdown"},
                ]}}).encode(),
                json.dumps({"devices": {"iOS 18.5": [
                    {"udid": UDID, "state": "Creating"},
                ]}}).encode(),
        ):
            with self.subTest(payload=payload):
                case = self.root / hashlib.sha256(payload).hexdigest()[:8]
                case.mkdir()
                original_root = self.root
                self.root = case
                try:
                    source = self.source()
                    error, manifest, _, public, commands = self.execute(source, state_payload=payload)
                    self.assertIsInstance(error, self.driver.CleanupError)
                    self.assertTrue(manifest["preview_collection_failed"])
                    self.assertFalse(any(c[:3] == ["xcrun", "simctl", "get_app_container"] for c in commands))
                    self.assertNotIn("Creating", public)
                finally:
                    self.root = original_root

    def test_preview_failure_retains_xcresult_when_tests_and_summary_succeed(self):
        source = self.source()
        error, manifest, _, _, _ = self.execute(source, omit_preview=True)
        self.assertIsNone(error)
        self.assertTrue(manifest["preview_collection_failed"])
        self.assertTrue(manifest["xcresult_summary_available"])
        self.assertEqual(manifest["status"], "success")
        files = self.payload(manifest, source)
        self.assertIn("diagnostics/Tests.xcresult/Info.plist", files)

    def test_protocol_failure_still_runs_runtime_and_skips_archive_with_real_statuses(self):
        source = self.source()
        error, manifest, _, _, commands = self.execute(source, failed_command=["swift", "test", "--package-path", "Packages/JinrorCore"])
        self.assertIsInstance(error, subprocess.CalledProcessError)
        self.assertIn(["bash", "Native/tests/preconnect-runtime.sh"], commands)
        self.assertFalse(any(c[:2] == ["xcodebuild", "archive"] for c in commands))
        groups = {item["name"]: item["status"] for item in manifest["groups"]}
        self.assertEqual(groups, {"protocol-and-app-tests": "failure", "native-runtime": "success", "iphone-ipa": "skipped"})
        steps = {item["name"]: item["status"] for item in manifest["steps"]}
        self.assertEqual(steps["python-tests"], "skipped")
        self.assertEqual(steps["archive"], "skipped")

    def test_runtime_failure_keeps_completed_protocol_results_and_skips_ipa(self):
        error, manifest, _, _, _ = self.execute(self.source(), failed_command=["bash", "Native/tests/preconnect-runtime.sh"])
        self.assertIsInstance(error, subprocess.CalledProcessError)
        self.assertEqual({g["name"]: g["status"] for g in manifest.get("groups", [])},
                         {"protocol-and-app-tests": "success", "native-runtime": "failure", "iphone-ipa": "skipped"})

    def test_both_summary_commands_failing_keep_full_bounded_bundle(self):
        source = self.source()
        error, manifest, log, public, _ = self.execute(source, summary_failure=True)
        self.assertIsNone(error, "optional diagnostic failures must not replace passing core tests")
        files = self.payload(manifest, source, log.getvalue())
        self.assertIn("diagnostics/Tests.xcresult/Info.plist", files)
        self.assertEqual(files["diagnostics/Tests.xcresult/Data/private"], b"PRIVATE_XCTEST_DETAIL")
        self.assertNotIn("PRIVATE_", public)

    def test_erase_failure_remains_cleanup_error_after_diagnostics(self):
        source = self.source()
        error, _, _, _, _ = self.execute(source, erase_failure=True)
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertTrue((source / "build/layout-previews/certificate-dark-landscape.png").is_file())

    def payload(self, manifest, source, text="private-log"):
        log = self.root / "payload.log"
        log.write_text(text, encoding="utf-8")
        data = self.driver.make_payload(manifest, log, source)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            return {m.name: archive.extractfile(m).read() for m in archive.getmembers()}

    def test_payload_allowlist_hashes_diagnostics_and_only_verified_ipa(self):
        source = self.source()
        (source / "build/layout-previews").mkdir()
        (source / "build/layout-previews/certificate-dark-landscape.png").write_bytes(PNG)
        (source / "build/test-diagnostics").mkdir()
        (source / "build/test-diagnostics/results.json").write_text('{"status":"failure"}')
        (source / "build/Tests.xcresult").mkdir()
        (source / "build/Tests.xcresult/Info.plist").write_bytes(b"bundle")
        (source / "build/Jinror.ipa").write_bytes(b"unverified")
        (source / "private.swift").write_bytes(b"DO_NOT_COLLECT")
        manifest = {"status": "failure", "steps": [{"name": "ipa-verification", "status": "failure"}]}
        files = self.payload(manifest, source)
        self.assertEqual(set(files), {"manifest.json", "logs/build.log",
                                    "diagnostics/layout-previews/certificate-dark-landscape.png",
                                    "diagnostics/test-diagnostics/results.json",
                                    "diagnostics/Tests.xcresult/Info.plist"})
        recorded = json.loads(files["manifest.json"])
        for name, data in files.items():
            if name != "manifest.json":
                self.assertIn({"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}, recorded["files"])
        manifest["steps"][0]["status"] = "success"
        self.assertEqual(self.payload(manifest, source)["artifacts/Jinror.ipa"], b"unverified")

    def test_payload_rejects_hardlinked_diagnostic_and_preview(self):
        for relative in ("build/layout-previews/certificate-dark-landscape.png", "build/Tests.xcresult/Data/blob"):
            with self.subTest(relative=relative):
                case = self.root / relative.replace("/", "-")
                case.mkdir()
                log = case / "log"
                log.write_bytes(b"log")
                source = case / "source"
                destination = source / relative
                destination.parent.mkdir(parents=True)
                private = case / "private"
                private.write_bytes(PNG)
                os.link(private, destination)
                with self.assertRaises(ValueError):
                    self.driver.make_payload({"status": "failure"}, log, source)

    def test_payload_rejects_oversized_preview_and_bundle_count_and_total(self):
        source = self.source()
        previews = source / "build/layout-previews"
        previews.mkdir()
        (previews / "certificate-dark-landscape.png").write_bytes(PNG)
        with mock.patch.object(self.driver, "MAX_PREVIEW_BYTES", 1, create=True), self.assertRaises(ValueError):
            self.payload({"status": "failure"}, source)
        (previews / "certificate-dark-landscape.png").unlink()
        bundle = source / "build/Tests.xcresult"
        bundle.mkdir()
        (bundle / "one").write_bytes(b"xx")
        (bundle / "two").write_bytes(b"xx")
        for constant, limit in (("MAX_XCRESULT_FILES", 1), ("MAX_DIAGNOSTIC_BYTES", 3), ("MAX_XCRESULT_FILE_BYTES", 1)):
            with self.subTest(constant=constant), mock.patch.object(self.driver, constant, limit, create=True), self.assertRaises(ValueError):
                self.payload({"status": "failure"}, source)

    def test_preview_collection_rejects_unknown_name_and_still_erases(self):
        source = self.source()
        error, _, _, public, commands = self.execute(source, preview_name="private-source.png")
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
        self.assertNotIn("private-source", public)

    def test_toolchain_is_private_and_refuses_wrong_architecture_or_old_sdk(self):
        for changed, value in ((("uname", "-m"), b"arm64\n"),
                               (("xcodebuild", "-version"), b"Xcode 15.4\nBuild version 15F31d\n"),
                               (("xcrun", "--sdk", "iphoneos", "--show-sdk-version"), b"15.4\n")):
            with self.subTest(changed=changed):
                source = self.root / changed[-1].replace("-", "")
                source.mkdir(exist_ok=True)
                original = self.platform_output
                public = io.StringIO()
                log = io.StringIO()
                manifest = {"steps": []}

                def tools(command, **options):
                    data = value if tuple(command) == changed else original(command)
                    try:
                        options["stdout"].write(data)
                    except TypeError:
                        options["stdout"].write(data.decode())
                    return subprocess.CompletedProcess(command, 0)

                with mock.patch.object(self.driver.subprocess, "run", side_effect=tools), contextlib.redirect_stdout(public), self.assertRaises(ValueError):
                    self.driver.run_private(source, log, manifest, self.env)
                self.assertIn("toolchain", manifest, "toolchain validation was skipped")
                self.assertEqual(next(item["status"] for item in manifest["steps"]
                                      if item["name"] == "toolchain-validation"), "failure")
                self.assertNotIn(value.decode().strip(), public.getvalue())

    def test_manifest_uses_workflow_sha_and_archive_digest(self):
        archived = []
        env = {**self.env, "JINROR_SOURCE_READ_TOKEN": "fixture-token", "GITHUB_WORKFLOW_SHA": "b" * 40}

        def download(sha, token, destination):
            with tarfile.open(destination, "w:gz") as archive:
                member = tarfile.TarInfo("root/file")
                member.size = 4
                archive.addfile(member, io.BytesIO(b"data"))
            archived.append(hashlib.sha256(destination.read_bytes()).hexdigest())

        with mock.patch.object(self.driver.os, "environ", env), mock.patch.object(self.driver, "download_source", side_effect=download), \
                mock.patch.object(self.driver, "run_private"), contextlib.redirect_stdout(io.StringIO()):
            status = self.driver.main(self.arguments("private", ("--source-sha", "c" * 40)))
        self.assertEqual(status, 0)
        manifest = json.loads(self.unpack()["manifest.json"])
        self.assertEqual(manifest["workflow_sha"], "b" * 40)
        self.assertEqual(manifest["automation_checkout_sha"], "a" * 40)
        self.assertEqual(manifest["source_archive_sha256"], archived[0])

    def test_preexisting_diagnostics_are_rejected_instead_of_reused(self):
        source = self.source()
        (source / "build/test-diagnostics").mkdir()
        (source / "build/test-diagnostics/results.json").write_text('{"stale":"PRIVATE_STALE_RESULT"}')
        error, _, _, public, commands = self.execute(source)
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertFalse(any(command[:2] == ["xcodebuild", "test"] for command in commands))
        self.assertNotIn("PRIVATE_STALE_RESULT", public)

    def test_total_payload_limit_includes_tar_headers_and_manifest(self):
        with mock.patch.object(self.driver, "MAX_PAYLOAD_BYTES", 1024), self.assertRaises(ValueError):
            self.payload({"status": "success"}, None)

    def test_oversized_modern_summary_is_fatal_even_when_legacy_would_succeed(self):
        with mock.patch.object(self.driver, "MAX_JSON_BYTES", 128):
            error, _, _, public, commands = self.execute(self.source(), summary_output=b"x" * 129)
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
        self.assertFalse(any(command[:2] == ["xcodebuild", "archive"] for command in commands))
        self.assertNotIn("x" * 129, public)

    def test_oversized_container_output_is_fatal_and_still_erases(self):
        error, _, _, _, commands = self.execute(self.source(), container_output=b"x" * 4097)
        self.assertIsInstance(error, self.driver.CleanupError)
        self.assertIn(["xcrun", "simctl", "erase", UDID], commands)

    def test_successful_tools_with_invalid_json_or_container_encoding_are_fatal(self):
        for kind in ("summary", "container"):
            with self.subTest(kind=kind):
                case = self.root / kind
                case.mkdir()
                original_root = self.root
                self.root = case
                try:
                    options = {"summary_output": b'{"broken":'} if kind == "summary" else {"container_output": b"\xff\n"}
                    error, _, _, _, commands = self.execute(self.source(), **options)
                    self.assertIsInstance(error, self.driver.CleanupError)
                    self.assertIn(["xcrun", "simctl", "erase", UDID], commands)
                finally:
                    self.root = original_root

    def test_simulator_tests_use_selected_device_without_parallel_clones(self):
        error, _, _, _, commands = self.execute(self.source())
        self.assertIsNone(error)
        command = next(command for command in commands if command[:2] == ["xcodebuild", "test"])
        self.assertIn("-parallel-testing-enabled", command)
        self.assertEqual(command[command.index("-parallel-testing-enabled") + 1], "NO")
        self.assertIn("-maximum-concurrent-test-simulator-destinations", command)
        self.assertEqual(command[command.index("-maximum-concurrent-test-simulator-destinations") + 1], "1")


if __name__ == "__main__":
    unittest.main()
