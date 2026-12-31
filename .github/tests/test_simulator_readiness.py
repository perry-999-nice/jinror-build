"""Regressions for the Run 21 simulator selection and startup gap."""
import contextlib
import io
import json
import subprocess
import unittest
from unittest import mock

import test_driver


UDID = test_driver.SIMULATOR_UDID
OTHER = "F12B3456-C789-4D01-8E23-F456789012AB"


class SimulatorReadinessTests(unittest.TestCase):
    setUp = test_driver.DriverTests.setUp

    def choose(self, runtimes, sdk="18.5"):
        manifest = {"steps": [], "toolchain": {"simulator_sdk": sdk}}
        def external(command, **options):
            options["stdout"].write(json.dumps({"devices": runtimes}).encode())
            return subprocess.CompletedProcess(command, 0)
        with mock.patch.object(self.driver.subprocess, "run", side_effect=external), \
                contextlib.redirect_stdout(io.StringIO()):
            return self.driver.select_ipad(self.root, io.StringIO(), manifest, {})

    def device(self, udid=UDID, name="iPad Pro", state="Shutdown"):
        return {"name": name, "isAvailable": True, "udid": udid, "state": state}

    def test_ipad_runtime_matches_selected_sdk_when_newer_runtimes_exist(self):
        destination = self.choose({
            "com.apple.CoreSimulator.SimRuntime.iOS-18-5": [self.device()],
            "com.apple.CoreSimulator.SimRuntime.iOS-26-2": [self.device(OTHER)],
        })
        self.assertEqual(destination, "platform=iOS Simulator,id=" + UDID)

    def test_missing_matching_runtime_does_not_fall_back_to_newer_ios(self):
        with self.assertRaisesRegex(ValueError, "SDK"):
            self.choose({"com.apple.CoreSimulator.SimRuntime.iOS-26-2": [self.device()]})

    def test_matching_runtime_still_requires_available_ipad(self):
        with self.assertRaises(ValueError):
            self.choose({"com.apple.CoreSimulator.SimRuntime.iOS-18-5": [self.device(name="iPhone 16")]})

    def execute(self, state="Shutdown", failure=None):
        source = self.root / "source"
        source.mkdir()
        manifest = {"steps": [], "test_suite": "reachability"}
        calls = []
        def external(command, **options):
            calls.append(command)
            if command == ["xcrun", "simctl", "list", "devices", "available", "--json"]:
                options["stdout"].write(json.dumps({"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-18-5": [self.device()]}}).encode())
            elif command == ["xcrun", "simctl", "list", "devices", "--json"]:
                options["stdout"].write(json.dumps({"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-18-5": [self.device(state=state)]}}).encode())
            elif command[:2] == ["xcodebuild", "test"]:
                bundle = source / "build/Tests.xcresult"
                bundle.mkdir()
                (bundle / "Info.plist").write_bytes(b"fixture")
            elif command[:5] == ["xcrun", "xcresulttool", "get", "test-results", "summary"]:
                options["stdout"].write(json.dumps(dict(result="Passed", totalTestCount=5, passedTests=5, failedTests=0, skippedTests=0, expectedFailures=0)).encode())
            else:
                result = test_driver.macos_probe(command, options)
                if result is not None:
                    return result
            return subprocess.CompletedProcess(command, 29 if command == failure else 0)
        error = None
        with mock.patch.object(self.driver.subprocess, "run", side_effect=external), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.driver.run_private(source, io.StringIO(), manifest, {})
            except Exception as caught:
                error = caught
        return calls, manifest, error

    def test_shutdown_device_is_booted_and_waited_before_exactly_one_test(self):
        calls, manifest, error = self.execute()
        self.assertIsNone(error)
        boot = ["xcrun", "simctl", "boot", UDID]
        ready = ["xcrun", "simctl", "bootstatus", UDID, "-b"]
        tests = [c for c in calls if c[:2] == ["xcodebuild", "test"]]
        self.assertIn(boot, calls)
        self.assertIn(ready, calls)
        self.assertEqual(len(tests), 1)
        self.assertLess(calls.index(boot), calls.index(ready))
        self.assertLess(calls.index(ready), calls.index(tests[0]))
        self.assertIn(["xcrun", "simctl", "erase", UDID], calls)

    def test_booted_device_still_waits_for_boot_completion(self):
        calls, manifest, error = self.execute(state="Booted")
        self.assertIsNone(error)
        self.assertNotIn(["xcrun", "simctl", "boot", UDID], calls)
        self.assertIn(["xcrun", "simctl", "bootstatus", UDID, "-b"], calls)

    def test_boot_wait_failure_prevents_tests_and_retains_cleanup(self):
        calls, manifest, error = self.execute(failure=["xcrun", "simctl", "bootstatus", UDID, "-b"])
        self.assertIsNotNone(error)
        self.assertFalse(any(c[:2] == ["xcodebuild", "test"] for c in calls))
        self.assertIn(["xcrun", "simctl", "erase", UDID], calls)
        self.assertEqual(manifest["groups"][0]["status"], "failure")


if __name__ == "__main__":
    unittest.main()
