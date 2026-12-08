"""Behavioral regressions for fail-closed execution and bounded collection."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest
from unittest import mock

import test_driver


class HardeningTests(unittest.TestCase):
    # Reuse only synthetic fixture helpers, without inheriting or importing a
    # TestCase class into this module's discovery namespace.
    setUp = test_driver.DriverTests.setUp
    arguments = test_driver.DriverTests.arguments
    invoke = test_driver.DriverTests.invoke
    unpack = test_driver.DriverTests.unpack

    def assert_no_publication(self, workspace, command_file, public):
        self.assertFalse(command_file.exists(), "rejected execution enabled upload")
        self.assertFalse(any(path.is_file() for path in workspace.rglob("*")),
                         "rejected execution retained a publishable file")
        self.assertNotIn("TAMPER_CANARY", public)
        self.assertNotIn("Traceback", public)

    def test_missing_or_foreign_execution_context_cannot_reach_build(self):
        changes = [
            ("GITHUB_TRIGGERING_ACTOR", None), ("GITHUB_TRIGGERING_ACTOR", "outsider"),
            ("GITHUB_EVENT_NAME", None), ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_EVENT_NAME", "workflow_run"),
            ("GITHUB_REF", None), ("GITHUB_REF", "refs/heads/feature"),
            ("GITHUB_REF", "refs/tags/main"),
            ("GITHUB_WORKFLOW_REF", None),
            ("GITHUB_WORKFLOW_REF", "perry-999-nice/jinror-build/.github/workflows/other.yml@refs/heads/main"),
            ("GITHUB_WORKFLOW_REF", "perry-999-nice/jinror-build/.github/workflows/build.yml@refs/heads/feature"),
        ]
        for index, (key, value) in enumerate(changes):
            with self.subTest(key=key, value=value):
                env = dict(self.env)
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
                workspace = self.root / ("rejected-" + str(index))
                result = self.invoke(env=env, extra=("--workspace", str(workspace)))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "")
                self.assertNotIn("stage: sample", result.stdout)
                self.assertFalse(workspace.exists())

    def test_context_is_rejected_before_source_token_lookup_or_network(self):
        token_accesses = []
        network = []

        class ObservedEnvironment(dict):
            def pop(self, key, *default):
                if key in {"JINROR_SOURCE_READ_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"}:
                    token_accesses.append(key)
                return super().pop(key, *default)

        def source_access(*arguments):
            network.append("source accessed")
            raise OSError("synthetic source unavailable")

        env = ObservedEnvironment({**self.env, "GITHUB_TRIGGERING_ACTOR": "outsider",
                                   "JINROR_SOURCE_READ_TOKEN": "synthetic-token"})
        with mock.patch.object(self.driver.os, "environ", env), \
             mock.patch.object(self.driver, "download_source", side_effect=source_access), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments("private", ("--source-sha", "a" * 40)))
        self.assertEqual(status, 1)
        self.assertEqual(token_accesses, [], "invalid context touched source credentials")
        self.assertEqual(network, [], "invalid context accessed a source service")
        self.assertFalse((self.root / "workspace").exists())

    def test_changed_public_recipient_is_rejected_before_build(self):
        self.recipient.write_text("TAMPER_CANARY\n", encoding="utf-8")
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "")
        self.assertNotIn("stage: sample", result.stdout)
        self.assertNotIn("TAMPER_CANARY", result.stdout)
        self.assertFalse((self.root / "workspace").exists())

    def test_oversized_recipient_is_rejected_before_open(self):
        self.recipient.write_bytes(b"x" * 16385)
        opened = []
        real_open = self.driver.os.open

        def tracked_open(path, *arguments, **options):
            opened.append(Path(path))
            return real_open(path, *arguments, **options)

        with mock.patch.object(self.driver.os, "environ", self.env), \
             mock.patch.object(self.driver.os, "open", side_effect=tracked_open), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments())
        self.assertEqual(status, 1)
        self.assertNotIn(self.recipient, opened, "oversized recipient was read before its size was checked")
        self.assertFalse((self.root / "workspace").exists())

    def test_hardlinked_recipient_and_encryption_tool_are_rejected(self):
        for name in ("recipient", "age"):
            with self.subTest(name=name):
                original = self.recipient if name == "recipient" else self.age
                linked = self.root / ("linked-" + original.name)
                os.link(original, linked)
                workspace = self.root / ("workspace-" + name)
                env = {**self.env, "AGE_BIN": str(linked)} if name == "age" else self.env
                extra = ("--workspace", str(workspace))
                if name == "recipient":
                    extra += ("--recipient-file", str(linked))
                try:
                    result = self.invoke(env=env, extra=extra)
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn("stage: sample", result.stdout)
                    self.assertFalse(workspace.exists())
                finally:
                    linked.unlink()

    def test_symlinked_integrity_input_is_rejected(self):
        linked = self.root / "linked-recipient.txt"
        try:
            linked.symlink_to(self.recipient)
        except OSError:
            self.skipTest("OS requires symlink privilege")
        result = self.invoke(extra=("--recipient-file", str(linked)))
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("stage: sample", result.stdout)
        self.assertFalse((self.root / "workspace").exists())

    def exercise_integrity_tamper(self, target_name, when):
        target = self.recipient if target_name == "recipient" else self.age
        workspace = self.root / ("workspace-" + target_name + "-" + when)
        command_file = self.root / ("output-" + target_name + "-" + when)
        env = {**self.env, "GITHUB_OUTPUT": str(command_file)}
        public = io.StringIO()
        original_sample = self.driver.run_sample
        original_run = self.driver.subprocess.run

        def change_input():
            with target.open("ab") as stream:
                stream.write(b"\nrem TAMPER_CANARY\n" if os.name == "nt" else b"\n# TAMPER_CANARY\n")

        def sample(*arguments):
            original_sample(*arguments)
            if when == "before-encryption":
                change_input()

        def external_tool(command, **options):
            result = original_run(command, **options)
            if when == "after-encryption" and "--encrypt" in command:
                change_input()
            return result

        with mock.patch.object(self.driver.os, "environ", env), \
             mock.patch.object(self.driver, "run_sample", side_effect=sample), \
             mock.patch.object(self.driver.subprocess, "run", side_effect=external_tool), \
             contextlib.redirect_stdout(public), contextlib.redirect_stderr(io.StringIO()):
            status = self.driver.main(self.arguments(extra=("--workspace", str(workspace))))
        self.assertEqual(status, 1)
        self.assert_no_publication(workspace, command_file, public.getvalue())

    def test_recipient_changed_before_encryption_blocks_upload(self):
        self.exercise_integrity_tamper("recipient", "before-encryption")

    def test_recipient_changed_after_encryption_blocks_upload(self):
        self.exercise_integrity_tamper("recipient", "after-encryption")

    def test_tool_changed_before_encryption_blocks_upload(self):
        self.exercise_integrity_tamper("age", "before-encryption")

    def test_tool_changed_after_encryption_blocks_upload(self):
        self.exercise_integrity_tamper("age", "after-encryption")

    def test_source_member_limit_stops_parsing_at_first_excess_member(self):
        archive_path = self.root / "many.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            for index in range(6):
                item = tarfile.TarInfo("root/file-" + str(index))
                item.size = 1
                archive.addfile(item, io.BytesIO(b"x"))
        destination = self.root / "extracted"
        destination.mkdir()
        parsed = []
        original_next = tarfile.TarFile.next

        def counted_next(archive):
            result = original_next(archive)
            # TarFile.open primes firstmember; iteration returns that same
            # cached object once more without parsing another tar header.
            if result is not None and result.name not in parsed:
                parsed.append(result.name)
            return result

        with mock.patch.object(self.driver, "MAX_SOURCE_MEMBERS", 3, create=True), \
             mock.patch.object(tarfile.TarFile, "next", counted_next):
            with self.assertRaises(ValueError):
                self.driver.extract_source(archive_path, destination)
        self.assertLessEqual(len(parsed), 4, "archive was fully parsed before rejecting excess members")
        self.assertEqual(list(destination.iterdir()), [])

    def test_capture_uses_a_regular_temporary_file(self):
        command = [sys.executable, "-c", "import os,stat; print('regular' if stat.S_ISREG(os.fstat(1).st_mode) else 'pipe',end='')"]
        manifest = {"steps": []}
        with (self.root / "probe.log").open("w+", encoding="utf-8") as log, \
             contextlib.redirect_stdout(io.StringIO()):
            result = self.driver.run_step("probe", command, self.root, log, manifest, self.env, True)
        self.assertEqual(result, b"regular")
        self.assertEqual(manifest["steps"], [{"name": "probe", "status": "success"}])

    def test_capture_above_limit_is_rejected_without_successful_step(self):
        manifest = {"steps": []}
        command = [sys.executable, "-c", "import sys;sys.stdout.write('x'*4097)"]
        with (self.root / "probe.log").open("w+", encoding="utf-8") as log:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                self.driver.run_step("selection", command, self.root, log, manifest, self.env, True)
            log.seek(0)
            self.assertNotIn("x" * 4097, log.read())
        self.assertEqual(manifest["steps"], [{"name": "selection", "status": "failure"}])

    def test_capture_at_limit_remains_usable(self):
        command = [sys.executable, "-c", "import sys;sys.stdout.write('x'*4096)"]
        with (self.root / "probe.log").open("w+", encoding="utf-8") as log, \
             contextlib.redirect_stdout(io.StringIO()):
            result = self.driver.run_step("selection", command, self.root, log, {"steps": []}, self.env, True)
            log.seek(0)
            self.assertIn("x" * 4096, log.read())
        self.assertEqual(result, b"x" * 4096)

    def test_log_limit_rejects_before_opening_oversized_data(self):
        log = self.root / "build.log"
        log.write_bytes(b"x" * 9)
        opened = []
        real_open = self.driver.os.open

        def tracked_open(*arguments, **options):
            opened.append(arguments[0])
            return real_open(*arguments, **options)

        with mock.patch.object(self.driver, "MAX_LOG_BYTES", 8, create=True), \
             mock.patch.object(self.driver.os, "open", side_effect=tracked_open):
            with self.assertRaises(ValueError):
                self.driver.make_payload({}, log, None)
        self.assertEqual(opened, [], "oversized log was opened before its stat size was checked")

    def test_ipa_limit_rejects_before_opening_oversized_artifact(self):
        source = self.root / "source"
        (source / "build").mkdir(parents=True)
        artifact = source / "build/Jinror.ipa"
        artifact.write_bytes(b"x" * 9)
        log = self.root / "build.log"
        log.write_bytes(b"log")
        opened = []
        real_open = self.driver.os.open

        def tracked_open(path, *arguments, **options):
            opened.append(Path(path))
            return real_open(path, *arguments, **options)

        with mock.patch.object(self.driver, "MAX_IPA_BYTES", 8, create=True), \
             mock.patch.object(self.driver.os, "open", side_effect=tracked_open):
            with self.assertRaises(ValueError):
                self.driver.make_payload({"steps": [{"name": "ipa-verification", "status": "success"}]}, log, source)
        self.assertNotIn(artifact, opened, "oversized IPA was opened before checking its stat size")

    def test_growing_log_is_rejected_by_bounded_read(self):
        log = self.root / "build.log"
        log.write_bytes(b"x")
        real_open = self.driver.os.open

        def grow_before_open(path, *arguments, **options):
            if Path(path) == log:
                log.write_bytes(b"x" * 9)
            return real_open(path, *arguments, **options)

        with mock.patch.object(self.driver, "MAX_LOG_BYTES", 8, create=True), \
             mock.patch.object(self.driver.os, "open", side_effect=grow_before_open):
            with self.assertRaises(ValueError):
                self.driver.make_payload({}, log, None)


if __name__ == "__main__":
    unittest.main()
