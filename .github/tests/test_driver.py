"""Acceptance tests: observable log, credential, archive, and output boundaries."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True


ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / ".github" / "scripts" / "build.py"
CANARY = "SYNTHETIC_PRIVATE_FAILURE_7a219e"
SIMULATOR_UDID = "A12B3456-C789-4D01-8E23-F456789012AB"
OWNER_ENV = {
    "GITHUB_ACTOR": "perry-999-nice",
    "GITHUB_TRIGGERING_ACTOR": "perry-999-nice",
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_REPOSITORY_OWNER": "perry-999-nice",
    "GITHUB_REPOSITORY": "perry-999-nice/jinror-build",
    "GITHUB_RUN_ID": "123456",
    "GITHUB_RUN_ATTEMPT": "2",
    "GITHUB_WORKFLOW": "Encrypted build",
    "GITHUB_WORKFLOW_REF": "perry-999-nice/jinror-build/.github/workflows/build.yml@refs/heads/main",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_WORKFLOW_SHA": "b" * 40,
}

MACOS_OUTPUTS = {
    ("uname", "-s"): b"Darwin\n", ("uname", "-m"): b"x86_64\n",
    ("xcodebuild", "-version"): b"Xcode 16.4\nBuild version 16F6\n",
    ("swift", "--version"): b"Apple Swift version 6.1.2\n",
    ("python3", "--version"): b"Python 3.11.9\n",
    ("xcrun", "--sdk", "iphoneos", "--show-sdk-version"): b"18.5\n",
    ("xcrun", "--sdk", "iphonesimulator", "--show-sdk-version"): b"18.5\n",
}


def macos_probe(command, options):
    """Replace only macOS external process boundaries, never driver behavior."""
    output = MACOS_OUTPUTS.get(tuple(command))
    if output is not None:
        options["stdout"].write(output)
        return subprocess.CompletedProcess(command, 0)
    if command == ["xcrun", "simctl", "list", "devices", "--json"]:
        options["stdout"].write(("{\"devices\":{\"iOS 18.5\":["
                                  "{\"udid\":\"" + SIMULATOR_UDID + "\",\"state\":\"Booted\"}"
                                  "]}}\n").encode())
        return subprocess.CompletedProcess(command, 0)
    if command[:3] == ["xcrun", "simctl", "get_app_container"]:
        return subprocess.CompletedProcess(command, 1)  # No app-container fixture in these tests.
    if command[:2] == ["xcrun", "xcresulttool"]:
        return subprocess.CompletedProcess(command, 1)  # No xcresult fixture in these tests.
    return None


def load_driver():
    if not DRIVER.is_file():
        return None
    spec = importlib.util.spec_from_file_location("jinror_build_driver", DRIVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GuardedEnvironment(dict):
    """Fail if sample execution attempts to look up a source credential."""
    def get(self, key, default=None):
        if key in {"JINROR_SOURCE_READ_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"}:
            raise AssertionError("sample touched a credential")
        return super().get(key, default)

    def __getitem__(self, key):
        if key in {"JINROR_SOURCE_READ_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"}:
            raise AssertionError("sample touched a credential")
        return super().__getitem__(key)


class DriverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Canonicalize the trusted temporary root before making fixtures: on
        # macOS /var is a system symlink, while integrity inputs reject links.
        self.root = Path(self.temp.name).resolve()
        self.recipient = self.root / "recipient.txt"
        self.recipient.write_bytes((ROOT / "recipient.txt").read_bytes())
        # External crypto is replaced at its process boundary; the real driver,
        # subprocess capture, tar packing, and cleanup still execute unchanged.
        tool = self.root / "fake_age.py"
        tool.write_text(
            "import pathlib,sys\n"
            "if '--version' in sys.argv: print('v1.4.0'); sys.exit(0)\n"
            "out=pathlib.Path(sys.argv[sys.argv.index('-o')+1])\n"
            "data=sys.stdin.buffer.read() if sys.argv[-1]=='-' else pathlib.Path(sys.argv[-1]).read_bytes()\n"
            "out.write_bytes(b'TEST-CIPHERTEXT\\n'+data)\n",
            encoding="utf-8",
        )
        if os.name == "nt":
            self.age = self.root / "fake-age.cmd"
            self.age.write_text('@"' + sys.executable + '" "' + str(tool) + '" %*\r\n')
        else:
            self.age = self.root / "fake-age"
            self.age.write_text('#!/bin/sh\nexec "' + sys.executable + '" "' + str(tool) + '" "$@"\n')
            self.age.chmod(0o700)
        # Never copy the host's ambient secrets into assertion diagnostics.
        baseline = ("PATH", "SystemRoot", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR",
                    "TMPDIR", "TMP", "TEMP", "HOME", "LANG", "LC_ALL")
        self.env = {name: os.environ[name] for name in baseline if name in os.environ}
        self.env.update(OWNER_ENV)
        self.env["AGE_BIN"] = str(self.age)
        self.driver = load_driver()

    def require_driver(self):
        self.assertIsNotNone(self.driver, "build driver implementation is missing")

    def arguments(self, mode="sample-success", extra=()):
        return ["--mode", mode, "--recipient-file", str(self.recipient),
                "--workspace", str(self.root / "workspace"), *extra]

    def invoke(self, mode="sample-success", env=None, extra=()):
        return subprocess.run([sys.executable, str(DRIVER), *self.arguments(mode, extra)],
                              capture_output=True, text=True, env=env or self.env)

    def unpack(self, workspace=None):
        output = (workspace or self.root / "workspace") / "output"
        self.assertEqual([p.name for p in output.iterdir()], ["payload.tar.age"])
        data = (output / "payload.tar.age").read_bytes()
        self.assertTrue(data.startswith(b"TEST-CIPHERTEXT\n"))
        with tarfile.open(fileobj=io.BytesIO(data.split(b"\n", 1)[1])) as archive:
            return {member.name: archive.extractfile(member).read()
                    for member in archive.getmembers()}

    def test_invalid_mode_is_generic_and_cannot_create_output(self):
        result = self.invoke("RAW_PRIVATE_INPUT_MARKER")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("RAW_PRIVATE_INPUT_MARKER", result.stdout)
        self.assertIn("result: failure", result.stdout)
        self.assertFalse((self.root / "workspace" / "output" / "payload.tar.age").exists())

    def test_private_requires_full_sha_before_network_or_credentials(self):
        for sha in ("", "main", "a" * 39, "a" * 40 + "; touch secret", "../source"):
            with self.subTest(sha=sha):
                result = self.invoke("private", extra=("--source-sha", sha))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("Traceback", result.stdout)
                self.assertFalse((self.root / "workspace" / "output" / "payload.tar.age").exists())

    def test_foreign_actor_or_repository_is_rejected(self):
        for change in ({"GITHUB_ACTOR": "outsider"},
                       {"GITHUB_REPOSITORY": "outsider/jinror-build"},
                       {"GITHUB_REPOSITORY_OWNER": "outsider"}):
            with self.subTest(change=change):
                result = self.invoke(env={**self.env, **change})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, "")
                self.assertFalse((self.root / "workspace" / "output" / "payload.tar.age").exists())

    def test_sample_never_reads_credentials_or_fetches_private_source(self):
        self.require_driver()
        guarded = GuardedEnvironment(self.env)
        public = io.StringIO()
        with mock.patch.object(self.driver.os, "environ", guarded), \
             mock.patch.object(self.driver, "download_source", side_effect=AssertionError("network attempted")), \
             contextlib.redirect_stdout(public), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments())
        self.assertEqual(status, 0, public.getvalue())
        files = self.unpack()
        self.assertEqual(set(files), {"manifest.json", "logs/build.log"})
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["status"], "success")
        self.assertIsNone(manifest["source_sha"])
        self.assertEqual(manifest["run_id"], "123456")

    def test_failure_child_stdout_and_stderr_only_enter_encrypted_log(self):
        result = self.invoke("sample-failure")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertNotIn(CANARY, result.stdout)
        self.assertNotIn("Traceback", result.stdout)
        files = self.unpack()
        self.assertIn(CANARY.encode(), files["logs/build.log"])
        self.assertIn(b"stdout", files["logs/build.log"])
        self.assertIn(b"stderr", files["logs/build.log"])
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["status"], "failure")
        self.assertEqual(manifest["steps"], [{"name": "sample", "status": "failure"}])

    def test_private_child_has_no_credentials_or_github_file_commands(self):
        self.require_driver()
        summary = self.root / "public-summary"
        env = {**self.env, "JINROR_SOURCE_READ_TOKEN": "source-secret",
               "GITHUB_TOKEN": "github-secret", "GH_TOKEN": "gh-secret",
               "GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(summary),
               "GITHUB_ENV": str(summary), "GITHUB_PATH": str(summary),
               "ACTIONS_RUNTIME_TOKEN": "artifact-secret", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc-secret",
               "ACTIONS_STEP_DEBUG": "true", "RUNNER_DEBUG": "1",
               "UNRELATED_SECRET": "should-not-inherit"}
        with mock.patch.object(self.driver.os, "environ", env):
            safe = self.driver.child_environment()
        script = ("import json,os,pathlib; "
                  "print(json.dumps(dict(os.environ))); "
                  "p=os.getenv('GITHUB_STEP_SUMMARY'); "
                  "pathlib.Path(p).write_text('LEAK') if p else None")
        log = io.StringIO()
        # A real subprocess observes the environment, rather than a mock call.
        result = subprocess.run([sys.executable, "-c", script], env=safe,
                                capture_output=True, text=True, check=True)
        child = json.loads(result.stdout)
        self.assertFalse(summary.exists())
        for forbidden in ("JINROR_SOURCE_READ_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_OUTPUT",
                          "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY", "ACTIONS_RUNTIME_TOKEN",
                          "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "RUNNER_DEBUG", "UNRELATED_SECRET"):
            self.assertNotIn(forbidden, child)
        self.assertEqual(child["ACTIONS_STEP_DEBUG"], "false")

    def test_child_launch_exception_is_generic_but_detail_is_encrypted(self):
        self.require_driver()
        captured = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), \
             mock.patch.object(self.driver, "run_sample", side_effect=OSError("RAW_EXCEPTION_CANARY")), \
             contextlib.redirect_stdout(captured), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments())
        self.assertEqual(status, 1)
        self.assertNotIn("RAW_EXCEPTION_CANARY", captured.getvalue())
        self.assertNotIn("Traceback", captured.getvalue())
        self.assertIn(b"RAW_EXCEPTION_CANARY", self.unpack()["logs/build.log"])

    def test_failed_encryption_leaves_no_plaintext_or_partial_artifact(self):
        self.require_driver()
        bad = self.root / "bad_age.py"
        bad.write_text("import pathlib,sys\n"
                       "if '--version' in sys.argv: print('v1.4.0'); sys.exit(0)\n"
                       "pathlib.Path(sys.argv[sys.argv.index('-o')+1]).write_bytes(b'partial')\n"
                       "print('ENCRYPTION_PRIVATE_ERROR',file=sys.stderr)\n"
                       "sys.exit(2)\n")
        # Reuse the external shim but replace its executable script.
        (self.root / "fake_age.py").write_bytes(bad.read_bytes())
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("ENCRYPTION_PRIVATE_ERROR", result.stdout)
        workspace = self.root / "workspace"
        self.assertFalse(any(p.is_file() for p in workspace.rglob("*")))

    def test_archive_rejects_traversal_and_both_link_types(self):
        self.require_driver()
        for name, kind, target in (("root/../../escape", tarfile.REGTYPE, ""),
                                   ("/absolute", tarfile.REGTYPE, ""),
                                   ("root\\..\\escape", tarfile.REGTYPE, ""),
                                   ("root/link", tarfile.SYMTYPE, "../../escape"),
                                   ("root/link", tarfile.LNKTYPE, "root/file")):
            with self.subTest(name=name, kind=kind):
                archive = self.root / "source.tar.gz"
                with tarfile.open(archive, "w:gz") as tar:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.linkname = target
                    if kind == tarfile.REGTYPE:
                        member.size = 4
                        tar.addfile(member, io.BytesIO(b"data"))
                    else:
                        tar.addfile(member)
                destination = self.root / "extract"
                destination.mkdir(exist_ok=True)
                with self.assertRaises(ValueError):
                    self.driver.extract_source(archive, destination)
                self.assertFalse((self.root / "escape").exists())

    def test_regular_archive_extracts_under_one_source_root(self):
        self.require_driver()
        archive = self.root / "source.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            item = tarfile.TarInfo("github-root/scripts/build.sh")
            item.size = 4
            item.mode = 0o755
            tar.addfile(item, io.BytesIO(b"test"))
        destination = self.root / "extract"
        destination.mkdir()
        source = self.driver.extract_source(archive, destination)
        self.assertEqual((source / "scripts/build.sh").read_bytes(), b"test")

    def test_packaging_only_collects_fixed_allowlist(self):
        self.require_driver()
        source = self.root / "source"
        (source / "build").mkdir(parents=True)
        (source / "build/Jinror.ipa").write_bytes(b"abc")
        (source / "build/Tests.xcresult").mkdir()
        (source / "build/Tests.xcresult/private").write_text("secret")
        (source / "source.swift").write_text("private source")
        log = self.root / "build.log"
        log.write_text("private diagnostics")
        payload = self.driver.make_payload({"status": "success", "steps": [
            {"name": "ipa-verification", "status": "success"}]}, log, source)
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            self.assertEqual(set(archive.getnames()),
                             {"manifest.json", "logs/build.log", "artifacts/Jinror.ipa"})
            self.assertTrue(all(member.isfile() for member in archive.getmembers()))
            manifest = json.load(archive.extractfile("manifest.json"))
            self.assertIn("artifacts", manifest, "IPA provenance is missing")
            self.assertEqual(manifest["artifacts"], [{
                "path": "artifacts/Jinror.ipa", "bytes": 3,
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            }])

    def test_redirect_never_sends_source_authorization_to_codeload(self):
        self.require_driver()
        import urllib.request
        request = urllib.request.Request("https://api.github.com/repos/perry-999-nice/jinror/tarball/" + "a" * 40,
                                         headers={"Authorization": "Bearer private-token"})
        handler = self.driver.SourceRedirectHandler()
        redirected = handler.redirect_request(request, None, 302, "Found", {},
                                             "https://codeload.github.com/perry-999-nice/jinror/legacy.tar.gz/" + "a" * 40)
        self.assertFalse(any(key.lower() == "authorization" for key in redirected.headers))
        for url in ("http://api.github.com/source", "https://example.com/source",
                    "https://api.github.com.evil.test/source", "https://user@api.github.com/source"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                handler.redirect_request(request, None, 302, "Found", {}, url)

    def test_cleanup_failure_cannot_publish_ciphertext(self):
        self.require_driver()
        captured = io.StringIO()
        with mock.patch.dict(os.environ, self.env, clear=True), \
             mock.patch.object(self.driver.shutil, "rmtree", side_effect=OSError("PRIVATE_CLEANUP_ERROR")), \
             contextlib.redirect_stdout(captured), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments())
        self.assertEqual(status, 1)
        self.assertNotIn("PRIVATE_CLEANUP_ERROR", captured.getvalue())
        self.assertFalse((self.root / "workspace/output/payload.tar.age").exists())

    def test_success_sets_fixed_upload_gate_only_after_encryption(self):
        output_file = self.root / "github-output"
        result = self.invoke(env={**self.env, "GITHUB_OUTPUT": str(output_file)})
        self.assertEqual(result.returncode, 0)
        self.assertTrue((self.root / "workspace/output/payload.tar.age").is_file())
        self.assertTrue(output_file.is_file(), "encrypted output did not enable the upload gate")
        self.assertEqual(output_file.read_text(), "payload_ready=true\n")

    def test_private_download_error_is_encrypted_and_source_token_is_removed(self):
        self.require_driver()
        env = {**self.env, "JINROR_SOURCE_READ_TOKEN": "fixture-read-token",
               "GH_TOKEN": "fixture-gh-token", "GITHUB_TOKEN": "fixture-github-token"}
        captured = io.StringIO()
        with mock.patch.object(self.driver.os, "environ", env), \
             mock.patch.object(self.driver, "download_source", side_effect=OSError("PRIVATE_DOWNLOAD_ERROR")), \
             contextlib.redirect_stdout(captured), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments("private", ("--source-sha", "b" * 40)))
        self.assertEqual(status, 1)
        self.assertNotIn("JINROR_SOURCE_READ_TOKEN", env)
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertNotIn("PRIVATE_DOWNLOAD_ERROR", captured.getvalue())
        files = self.unpack()
        self.assertIn(b"PRIVATE_DOWNLOAD_ERROR", files["logs/build.log"])
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["source_sha"], "b" * 40)
        self.assertEqual(manifest["steps"], [{"name": "source", "status": "failure"}])

    def test_packaging_rejects_hardlinked_ipa(self):
        self.require_driver()
        source = self.root / "source"
        (source / "build").mkdir(parents=True)
        private = self.root / "private.txt"
        private.write_text("private source")
        os.link(private, source / "build/Jinror.ipa")
        log = self.root / "build.log"
        log.write_text("diagnostics")
        with self.assertRaises(ValueError):
            self.driver.make_payload({"steps": [{"name": "ipa-verification", "status": "success"}]}, log, source)

    def test_success_sample_captures_canary_and_cannot_write_file_commands(self):
        public_file = self.root / "public-file"
        env = {**self.env, "GITHUB_STEP_SUMMARY": str(public_file),
               "GITHUB_ENV": str(public_file), "GITHUB_PATH": str(public_file)}
        result = self.invoke(env=env)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(public_file.exists())
        self.assertEqual(result.stderr, "")
        self.assertNotIn(CANARY, result.stdout)
        self.assertIn(CANARY.encode(), self.unpack()["logs/build.log"])

    def test_packaging_rejects_symlinked_artifact_parent(self):
        self.require_driver()
        source = self.root / "source"
        source.mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "Jinror.ipa").write_bytes(b"private file")
        try:
            (source / "build").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("OS requires symlink privilege")
        log = self.root / "build.log"
        log.write_text("diagnostics")
        with self.assertRaises(ValueError):
            self.driver.make_payload({}, log, source)

    def test_xcodebuild_derived_data_stays_inside_source_cleanup_boundary(self):
        self.require_driver()
        source = self.root / "source"
        (source / "build").mkdir(parents=True)
        (source / "build/Jinror.ipa").write_bytes(b"fixture")
        invocations = []

        def build_tool(command, **options):
            # macOS tools are unavailable here. Keep the real run_private and
            # run_step argument plumbing; replace only external tool execution.
            invocations.append((list(command), options["cwd"]))
            probe = macos_probe(command, options)
            if probe is not None:
                return probe
            output = ("platform=iOS Simulator,id=" + SIMULATOR_UDID + "\n").encode() if command == [
                "python3", "scripts/select-simulator.py"] else None
            if output is not None:
                options["stdout"].write(output)
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(self.driver.subprocess, "run", side_effect=build_tool), \
             contextlib.redirect_stdout(io.StringIO()):
            self.driver.run_private(source, io.StringIO(), {"steps": []}, {})

        xcodebuilds = [(command, cwd) for command, cwd in invocations
                       if command[:2] in (["xcodebuild", "test"], ["xcodebuild", "archive"])]
        self.assertEqual(len(xcodebuilds), 2)
        self.assertEqual([cmd[cmd.index("-scheme") + 1] for cmd, _ in xcodebuilds], ["Jinror", "Jinror"])
        expected = {"test": "build/SimulatorDerivedData", "archive": "build/ArchiveDerivedData"}
        for command, cwd in xcodebuilds:
            with self.subTest(action=command[1]):
                self.assertEqual(cwd, source)
                self.assertIn("-derivedDataPath", command, "Xcode would use its external default directory")
                path = command[command.index("-derivedDataPath") + 1]
                self.assertEqual(path, expected[command[1]])
                self.assertTrue((cwd / path).resolve().is_relative_to(source.resolve()))

    def test_private_suite_choice(self):
        event = self.root / "event.json"
        arguments = self.arguments("private", ("--event-file", str(event)))
        with mock.patch.object(self.driver.os, "environ", self.env):
            inputs = {"source_sha": "f" * 40}
            event.write_text(json.dumps({"inputs": inputs}))
            self.assertEqual(self.driver.parse_arguments(arguments).test_suite, "standard")
            inputs["test_suite"] = "reachability"
            event.write_text(json.dumps({"inputs": inputs}))
            self.assertEqual(self.driver.parse_arguments(arguments).test_suite, "reachability")
            with self.assertRaises(ValueError):
                self.driver.parse_arguments(self.arguments("sample-success", ("--event-file", str(event))))
            inputs["test_suite"] = "unexpected"
            event.write_text(json.dumps({"inputs": inputs}))
            with self.assertRaises(ValueError):
                self.driver.parse_arguments(arguments)

    def test_reachability_dispatch_marks_failure_and_publishes_only_encrypted_evidence(self):
        event = self.root / "event.json"
        event.write_text(json.dumps({"inputs": {"source_sha": "f" * 40, "test_suite": "reachability"}}))
        output = self.root / "output.txt"
        env = {**self.env, "GITHUB_OUTPUT": str(output), "JINROR_SOURCE_READ_TOKEN": "fixture"}

        def source_fixture(sha, token, destination):
            with tarfile.open(destination, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo("fixture-root/fixture"))

        def private_failure(source, log, manifest, environment):
            bundle = source / "build/Tests.xcresult"
            bundle.mkdir(parents=True)
            (bundle / "Info.plist").write_bytes(b"fixture")
            raise ValueError(CANARY)

        public = io.StringIO()
        with mock.patch.object(self.driver.os, "environ", env), \
             mock.patch.object(self.driver, "download_source", side_effect=source_fixture), \
             mock.patch.object(self.driver, "run_private", side_effect=private_failure), \
             contextlib.redirect_stdout(public), contextlib.redirect_stderr(public):
            result = self.driver.main(self.arguments("private", ("--event-file", str(event))))
        self.assertEqual(result, 1)
        self.assertNotIn(CANARY, public.getvalue())
        self.assertEqual(output.read_text(), "payload_ready=true\n")
        payload = self.unpack()
        manifest = json.loads(payload["manifest.json"])
        self.assertEqual(manifest["test_suite"], "reachability")
        self.assertEqual(manifest["status"], "failure")
        self.assertIn(CANARY.encode(), payload["logs/build.log"])
        self.assertIn("diagnostics/Tests.xcresult/Info.plist", payload)

    def exercise_reachability(self, *, status=0, count=5, skip=0, ipad=True, summary=True):
        source = self.root / "source"
        source.mkdir()
        calls = []
        manifest = {"steps": [], "test_suite": "reachability"}
        stats = {"totalTestCount": count, "passedTests": count - skip, "skippedTests": skip,
                 "failedTests": 0, "expectedFailures": 0, "result": "Passed"}

        def external(command, **options):
            calls.append(command)
            if command == ["xcrun", "simctl", "list", "devices", "available", "--json"]:
                devices = [{"name": "iPhone 16", "isAvailable": True, "udid": "wrong-family"}]
                if ipad:
                    devices.append({"name": "iPad Pro", "isAvailable": True, "udid": SIMULATOR_UDID})
                listing = {"devices": {"com.apple.CoreSimulator.SimRuntime.iOS-18-5": devices}}
                options["stdout"].write(json.dumps(listing).encode())
            elif command[:2] == ["xcodebuild", "test"]:
                bundle = source / command[command.index("-resultBundlePath") + 1]
                bundle.mkdir()
                (bundle / "Info.plist").write_bytes(b"fixture")
                return subprocess.CompletedProcess(command, status)
            elif command[:5] == ["xcrun", "xcresulttool", "get", "test-results", "summary"] and summary:
                options["stdout"].write(json.dumps(stats).encode())
            else:
                return macos_probe(command, options) or subprocess.CompletedProcess(command, 0)
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(self.driver.subprocess, "run", side_effect=external), contextlib.redirect_stdout(io.StringIO()):
            try:
                self.driver.run_private(source, io.StringIO(), manifest, {})
                manifest["status"] = "success"
            except (ValueError, subprocess.CalledProcessError) as error:
                manifest["status"] = "failure"
                if status:
                    self.assertIsInstance(error, subprocess.CalledProcessError)
                    self.assertEqual(error.returncode, status)
        expected = ipad and not status and summary and count == 5 and not skip
        self.assertEqual(manifest["status"], "success" if expected else "failure")
        self.assertFalse(any(cmd[:2] == ["xcodebuild", "archive"] for cmd in calls))
        self.assertNotIn(["python3", "scripts/select-simulator.py"], calls)
        tests = [cmd for cmd in calls if cmd[:2] == ["xcodebuild", "test"]]
        if not ipad:
            self.assertFalse(tests)
            return
        self.assertEqual(len(tests), 1)
        command = tests[0]
        self.assertEqual(command[command.index("-scheme") + 1], "JinrorReachabilityUI")
        self.assertEqual(command[command.index("-destination") + 1], "platform=iOS Simulator,id=" + SIMULATOR_UDID)
        self.assertIn(["xcrun", "simctl", "erase", SIMULATOR_UDID], calls)
        self.assertTrue(all(group["status"] == "skipped" for group in manifest["groups"]
                            if group["name"] in ("native-runtime", "iphone-ipa")))
        log = self.root / "build.log"
        log.write_text("test log")
        with tarfile.open(fileobj=io.BytesIO(self.driver.make_payload(manifest, log, source))) as payload:
            self.assertIn("diagnostics/Tests.xcresult/Info.plist", payload.getnames())
            self.assertNotIn("artifacts/Jinror.ipa", payload.getnames())

    def test_reachability_keeps_success_evidence(self):
        self.exercise_reachability()

    def test_reachability_keeps_failure_code_and_evidence(self):
        self.exercise_reachability(status=65)

    def test_reachability_rejects_empty_run(self):
        self.exercise_reachability(count=0)

    def test_reachability_rejects_skip(self):
        self.exercise_reachability(skip=1)

    def test_reachability_rejects_missing_summary(self):
        self.exercise_reachability(summary=False)

    def test_reachability_never_falls_back_to_phone(self):
        self.exercise_reachability(ipad=False)

    def assert_isolated_temporary_environment(self, mode):
        self.require_driver()
        log_label = "OBSERVED_TEMPORARY_ENV="

        def observe(cwd, log, manifest, environment):
            script = ("import json,os,pathlib,tempfile\n"
                      "values={name:os.environ.get(name) for name in ('TMPDIR','TMP','TEMP')}\n"
                      "values['actual']=tempfile.gettempdir()\n"
                      "with tempfile.TemporaryFile() as temporary: temporary.write(b'private fixture')\n"
                      "print('" + log_label + "'+json.dumps(values))\n")
            self.driver.run_step("temporary-environment-probe", [sys.executable, "-c", script],
                                 cwd, log, manifest, environment)

        def sample(mode, cwd, log, manifest, environment):
            observe(cwd, log, manifest, environment)

        def source_fixture(sha, token, destination):
            with tarfile.open(destination, "w:gz") as archive:
                member = tarfile.TarInfo("fixture-root/fixture")
                member.size = 4
                archive.addfile(member, io.BytesIO(b"data"))

        env = {**self.env, "JINROR_SOURCE_READ_TOKEN": "fixture-source-read-token"}
        captured = io.StringIO()
        with mock.patch.object(self.driver.os, "environ", env), \
             mock.patch.object(self.driver, "download_source", side_effect=source_fixture), \
             mock.patch.object(self.driver, "run_sample", side_effect=sample), \
             mock.patch.object(self.driver, "run_private", side_effect=observe), \
             contextlib.redirect_stdout(captured), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments(mode, ("--source-sha", "c" * 40)))
        self.assertEqual(status, 0, captured.getvalue())
        log = self.unpack()["logs/build.log"].decode()
        observation = next(line for line in log.splitlines() if line.startswith(log_label))
        values = json.loads(observation[len(log_label):])
        workspace = self.root / "workspace"
        for value in values.values():
            self.assertIsNotNone(value, "child temporary directory setting is absent")
            self.assertTrue(Path(value).is_relative_to(workspace), "child used a host temporary directory")
            self.assertEqual(Path(value).name, "tmp")
            self.assertFalse(Path(value).exists(), "private temporary directory survived cleanup")
        self.assertEqual(len(set(values.values())), 1)

    def test_sample_child_temporary_directories_are_inside_removed_scratch(self):
        self.assert_isolated_temporary_environment("sample-success")

    def test_private_child_temporary_directories_are_inside_removed_scratch(self):
        self.assert_isolated_temporary_environment("private")

    def test_simulator_is_shutdown_and_erased_when_xcode_tests_fail(self):
        self.require_driver()
        source = self.root / "source"
        source.mkdir()
        observed = []
        log = io.StringIO()

        def tools(command, **options):
            observed.append(list(command))
            probe = macos_probe(command, options)
            if probe is not None:
                return probe
            if command == ["python3", "scripts/select-simulator.py"]:
                output = ("platform=iOS Simulator,id=" + SIMULATOR_UDID + "\n").encode()
                options["stdout"].write(output)
                return subprocess.CompletedProcess(command, 0)
            if command[:2] == ["xcodebuild", "test"]:
                options["stdout"].write("PRIVATE_XCODE_FAILURE_DETAIL\n")
                return subprocess.CompletedProcess(command, 17)
            return subprocess.CompletedProcess(command, 0)

        public = io.StringIO()
        with mock.patch.object(self.driver.subprocess, "run", side_effect=tools), \
             contextlib.redirect_stdout(public), self.assertRaises(subprocess.CalledProcessError):
            self.driver.run_private(source, log, {"steps": []}, {})
        shutdown = observed.index(["xcrun", "simctl", "shutdown", SIMULATOR_UDID])
        erase = observed.index(["xcrun", "simctl", "erase", SIMULATOR_UDID])
        runtime = observed.index(["bash", "Native/tests/preconnect-runtime.sh"])
        self.assertLess(shutdown, erase)
        self.assertLess(erase, runtime)
        self.assertNotIn("PRIVATE_XCODE_FAILURE_DETAIL", public.getvalue())
        self.assertIn("PRIVATE_XCODE_FAILURE_DETAIL", log.getvalue())

    def test_simulator_destination_must_be_exact_uuid_before_running_tests(self):
        self.require_driver()
        source = self.root / "source"
        source.mkdir()
        for destination in ("platform=iOS Simulator,id=fixture\n",
                            "platform=iOS Simulator,id=" + SIMULATOR_UDID + ",name=other\n",
                            "platform=iOS Simulator,id=" + SIMULATOR_UDID + "\nid=other\n"):
            observed = []

            def tools(command, **options):
                observed.append(list(command))
                probe = macos_probe(command, options)
                if probe is not None:
                    return probe
                if command == ["python3", "scripts/select-simulator.py"]:
                    options["stdout"].write(destination.encode())
                    return subprocess.CompletedProcess(command, 0)
                return subprocess.CompletedProcess(command, 0)

            with self.subTest(destination=destination), \
                 mock.patch.object(self.driver.subprocess, "run", side_effect=tools), \
                 contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                self.driver.run_private(source, io.StringIO(), {"steps": []}, {})
            self.assertFalse(any(command[:2] == ["xcodebuild", "test"] or command[:2] == ["xcrun", "simctl"]
                                 for command in observed),
                             "invalid destination reached a simulator tool")

    def test_simulator_erase_gates_upload_and_shutdown_error_keeps_failure_log(self):
        self.require_driver()
        for failed_action in ("shutdown", "erase"):
            with self.subTest(failed_action=failed_action):
                workspace = self.root / ("workspace-" + failed_action)
                output_command = self.root / ("output-command-" + failed_action)
                observed = []
                real_subprocess_run = subprocess.run

                def source_fixture(sha, token, destination):
                    with tarfile.open(destination, "w:gz") as archive:
                        member = tarfile.TarInfo("fixture-root/fixture")
                        member.size = 4
                        archive.addfile(member, io.BytesIO(b"data"))

                def tools(command, **options):
                    if command[0] == str(self.age):
                        return real_subprocess_run(command, **options)
                    observed.append(list(command))
                    probe = macos_probe(command, options)
                    if probe is not None:
                        return probe
                    if command == ["python3", "scripts/select-simulator.py"]:
                        options["stdout"].write((
                            "platform=iOS Simulator,id=" + SIMULATOR_UDID + "\n").encode())
                        return subprocess.CompletedProcess(command, 0)
                    if failed_action == "shutdown" and command[:2] == ["xcodebuild", "test"]:
                        options["stdout"].write("PRIVATE_XCODE_COMPILE_ERROR\n")
                        return subprocess.CompletedProcess(command, 17)
                    if command[:3] == ["xcrun", "simctl", failed_action]:
                        options["stdout"].write("PRIVATE_SIMULATOR_CLEANUP_ERROR\n")
                        return subprocess.CompletedProcess(command, 18)
                    if command == ["bash", "scripts/package-ipa.sh"]:
                        (options["cwd"] / "build/Jinror.ipa").write_bytes(b"fixture")
                    return subprocess.CompletedProcess(command, 0)

                env = {**self.env, "JINROR_SOURCE_READ_TOKEN": "fixture-source-read-token",
                       "GITHUB_OUTPUT": str(output_command)}
                public = io.StringIO()
                with mock.patch.object(self.driver.os, "environ", env), \
                     mock.patch.object(self.driver, "download_source", side_effect=source_fixture), \
                     mock.patch.object(self.driver.subprocess, "run", side_effect=tools), \
                     contextlib.redirect_stdout(public), contextlib.redirect_stderr(io.StringIO()):
                    status = self.driver.main(["--mode", "private", "--source-sha", "d" * 40,
                                               "--recipient-file", str(self.recipient), "--workspace", str(workspace)])
                self.assertEqual(status, 1)
                if failed_action == "shutdown":
                    self.assertTrue(output_command.is_file(), "successful erase discarded the encrypted build failure log")
                    self.assertEqual(output_command.read_text(), "payload_ready=true\n")
                    files = self.unpack(workspace)
                    self.assertIn(b"PRIVATE_XCODE_COMPILE_ERROR", files["logs/build.log"])
                    self.assertIn(b"PRIVATE_SIMULATOR_CLEANUP_ERROR", files["logs/build.log"])
                    manifest = json.loads(files["manifest.json"])
                    self.assertEqual(manifest["status"], "failure")
                    steps = {step["name"]: step["status"] for step in manifest["steps"]}
                    self.assertEqual(steps["simulator-tests"], "failure")
                    self.assertEqual(steps["simulator-shutdown"], "failure")
                    self.assertEqual(steps["simulator-erase"], "success")
                else:
                    self.assertFalse(output_command.exists(), "failed erase enabled artifact upload")
                    self.assertFalse(any(path.is_file() for path in workspace.rglob("*")),
                                     "failed erase retained ciphertext or plaintext files")
                self.assertIn(["xcrun", "simctl", "shutdown", SIMULATOR_UDID], observed)
                self.assertIn(["xcrun", "simctl", "erase", SIMULATOR_UDID], observed)
                self.assertNotIn("PRIVATE_SIMULATOR_CLEANUP_ERROR", public.getvalue())
                self.assertNotIn("PRIVATE_XCODE_COMPILE_ERROR", public.getvalue())


if __name__ == "__main__":
    unittest.main()
