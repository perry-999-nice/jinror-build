#!/usr/bin/env python3
"""Manual build boundary: only constant progress messages reach the public log."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import traceback
import urllib.parse
import urllib.request


OWNER = "perry-999-nice"
REPOSITORY = OWNER + "/jinror-build"
SOURCE_REPOSITORY = OWNER + "/jinror"
WORKFLOW_REF = REPOSITORY + "/.github/workflows/build.yml@refs/heads/main"
EXPECTED_RECIPIENT_SHA256 = "838994b25339451366c8a35f0950724f406b708f5d8e6af124b10d0e781bf364"
MAX_SOURCE_BYTES = 2 * 1024 * 1024 * 1024
MAX_SOURCE_MEMBERS = 200000
MAX_CAPTURE_BYTES = 4096
MAX_SIMULATOR_STATE_BYTES = 1024 * 1024
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_IPA_BYTES = 1024 * 1024 * 1024
MAX_PREVIEW_BYTES = 16 * 1024 * 1024
MAX_PREVIEW_TOTAL_BYTES = 128 * 1024 * 1024
MAX_PREVIEW_FILES = 32
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_XCRESULT_FILE_BYTES = 128 * 1024 * 1024
MAX_XCRESULT_FILES = 20000
MAX_DIAGNOSTIC_BYTES = 512 * 1024 * 1024
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024 * 1024
PREVIEW_NAMES = frozenset(name + ".png" for name in (
    "home-portrait", "home-small-landscape", "home-accessibility3", "remote-portrait",
    "remote-small-landscape", "remote-fullscreen-expanded", "remote-fullscreen-collapsed",
    "remote-fullscreen-collapsed-mouse", "remote-fullscreen-small", "remote-fullscreen-accessibility3",
    "certificate-dark-landscape", "certificate-light-landscape", "certificate-accessibility3"))


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid arguments")


class CleanupError(RuntimeError):
    """A privacy cleanup failure forbids packaging or artifact upload."""


class CollectionError(CleanupError, ValueError):
    """Unsafe or excessive diagnostic inputs also forbid artifact upload."""


def child_environment():
    # Deny by default: neither GitHub file-command destinations nor any token
    # (including unrelated secrets and artifact/OIDC runtime tokens) is inherited.
    allowed = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TMP", "TEMP",
               "SystemRoot", "SYSTEMROOT", "COMSPEC", "PATHEXT", "WINDIR",
               "LANG", "LC_ALL", "DEVELOPER_DIR", "SDKROOT")
    result = {name: os.environ[name] for name in allowed if name in os.environ}
    result.update({"CI": "true", "ACTIONS_STEP_DEBUG": "false", "ACTIONS_RUNNER_DEBUG": "false"})
    return result


def validate_source_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in {"api.github.com", "codeload.github.com"}
            or parsed.username is not None or parsed.password is not None
            or parsed.port not in (None, 443)):
        raise ValueError("source URL rejected")


class SourceRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        validate_source_url(newurl)
        redirected = super().redirect_request(request, fp, code, msg, headers, newurl)
        if redirected is not None and urllib.parse.urlsplit(newurl).hostname != "api.github.com":
            redirected.remove_header("Authorization")
        return redirected


def download_source(sha, token, destination):
    url = "https://api.github.com/repos/" + SOURCE_REPOSITORY + "/tarball/" + sha
    validate_source_url(url)
    request = urllib.request.Request(url, headers={
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "jinror-encrypted-build",
    })
    opener = urllib.request.build_opener(SourceRedirectHandler())
    with opener.open(request, timeout=90) as response, open(destination, "xb") as output:
        validate_source_url(response.geturl())
        total = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SOURCE_BYTES:
                raise ValueError("source archive is too large")
            output.write(chunk)


def extract_source(archive_path, destination):
    # Validate every member before writing anything. No extract()/extractall(),
    # links, special files, Windows paths, duplicate files, or parent components.
    with tarfile.open(archive_path, "r:gz") as archive:
        members = []
        roots = set()
        total = 0
        for member in archive:
            if len(members) >= MAX_SOURCE_MEMBERS:
                raise ValueError("invalid source archive")
            path = PurePosixPath(member.name)
            if ("\\" in member.name or ":" in member.name or path.is_absolute()
                    or any(part in ("", ".", "..") for part in member.name.rstrip("/").split("/"))
                    or not (member.isdir() or member.isfile())):
                raise ValueError("unsafe source member")
            roots.add(path.parts[0])
            total += member.size
            if total > MAX_SOURCE_BYTES:
                raise ValueError("expanded source archive is too large")
            members.append(member)
        if not members or len(roots) != 1:
            raise ValueError("source archive must have one root")
        for member in members:
            target = destination.joinpath(*PurePosixPath(member.name).parts)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, open(target, "xb") as output:
                    shutil.copyfileobj(source, output)
                target.chmod(0o755 if member.mode & 0o111 else 0o600)
        source = destination / next(iter(roots))
        if not source.is_dir():
            raise ValueError("source root is not a directory")
        return source


def bounded_capture(command, environment, stderr, cwd=None, max_bytes=MAX_CAPTURE_BYTES):
    # Child output goes to disk rather than an unbounded PIPE allocation. Only
    # the bounded result is read into memory; excess output fails closed.
    with tempfile.TemporaryFile(dir=environment.get("TMPDIR")) as capture:
        result = subprocess.run(command, cwd=cwd, env=environment, stdout=capture,
                                stderr=stderr, check=False)
        capture.flush()
        if os.fstat(capture.fileno()).st_size > max_bytes:
            raise CollectionError("captured output is too large")
        capture.seek(0)
        output = capture.read(max_bytes + 1)
        if len(output) > max_bytes:
            raise CollectionError("captured output is too large")
    return result, output


def run_step(name, command, cwd, log, manifest, environment, capture=False,
             capture_limit=MAX_CAPTURE_BYTES):
    print("stage: " + name, flush=True)
    item = {"name": name, "status": "failure"}
    manifest["steps"].append(item)
    log.write("\n== " + name + " ==\n")
    log.flush()
    if capture:
        result, output = bounded_capture(command, environment, log, cwd,
                                         max_bytes=capture_limit)
        log.write(output.decode("utf-8", errors="replace"))
        log.flush()
    else:
        result = subprocess.run(command, cwd=cwd, env=environment, stdout=log,
                                stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise subprocess.CalledProcessError(result.returncode, command)
    item["status"] = "success"
    return output if capture else None


def run_sample(mode, cwd, log, manifest, environment):
    # This marker is deliberately NOT registered as a GitHub Secret. Both modes
    # exercise real stdout/stderr and attempted GitHub file-command writes.
    code = ("import os,pathlib,sys\n"
            "print('stdout SYNTHETIC_PRIVATE_FAILURE_7a219e', flush=True)\n"
            "print('stderr SYNTHETIC_PRIVATE_FAILURE_7a219e', file=sys.stderr, flush=True)\n"
            "for name in ('GITHUB_STEP_SUMMARY','GITHUB_OUTPUT','GITHUB_ENV','GITHUB_PATH'):\n"
            " p=os.getenv(name)\n"
            " if p: pathlib.Path(p).write_text('SYNTHETIC_PRIVATE_FAILURE_7a219e')\n"
            "sys.exit(" + ("7" if mode == "sample-failure" else "0") + ")\n")
    run_step("sample", [sys.executable, "-c", code], cwd, log, manifest, environment)


def run_operation(name, action, log, manifest):
    print("stage: " + name, flush=True)
    item = {"name": name, "status": "failure"}
    manifest["steps"].append(item)
    log.write("\n== " + name + " ==\n")
    log.flush()
    result = action()
    item["status"] = "success"
    return result


def inspect_toolchain(source, log, manifest, environment):
    toolchain = manifest["toolchain"] = {}
    commands = (
        ("system", ["uname", "-s"]), ("architecture", ["uname", "-m"]),
        ("xcode", ["xcodebuild", "-version"]), ("swift", ["swift", "--version"]),
        ("python", ["python3", "--version"]),
        ("iphoneos_sdk", ["xcrun", "--sdk", "iphoneos", "--show-sdk-version"]),
        ("simulator_sdk", ["xcrun", "--sdk", "iphonesimulator", "--show-sdk-version"]),
    )
    for name, command in commands:
        toolchain[name] = run_step("toolchain-" + name, command, source, log, manifest,
                                   environment, capture=True).decode("utf-8").strip()

    def validate():
        if toolchain["system"] != "Darwin" or toolchain["architecture"] != "x86_64":
            raise ValueError("unsupported build host")
        xcode = re.search(r"\bXcode (\d+)", toolchain["xcode"])
        # Both xcresulttool forms below are supported by the reviewed Xcode 16
        # runner. This is a build-host requirement; the app still targets iOS 16.
        if xcode is None or int(xcode.group(1)) < 16:
            raise ValueError("Xcode 16 or newer required")
        for name in ("iphoneos_sdk", "simulator_sdk"):
            sdk = re.fullmatch(r"(\d+)(?:\.\d+){0,2}", toolchain[name])
            if sdk is None or int(sdk.group(1)) < 16:
                raise ValueError("iOS 16 or newer SDK required")
        if not toolchain["swift"] or not toolchain["python"]:
            raise ValueError("toolchain version unavailable")
    run_operation("toolchain-validation", validate, log, manifest)


def checked_directory(path, allow_missing=False):
    path = Path(path).absolute()
    if ".." in path.parts:
        raise CollectionError("unsafe diagnostic directory")
    for component in (path, *path.parents):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if allow_missing:
                continue
            raise
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise CollectionError("diagnostic directory must not contain links")
    return path


def diagnostic_tree(root, file_limit, byte_limit, total_limit):
    checked_directory(root)
    files = {}
    total = 0
    # Walk explicitly without following directory links, validating before descent.
    pending = [root]
    directories = 0
    while pending:
        directory = pending.pop()
        checked_directory(directory)
        directories += 1
        if directories > file_limit:
            raise CollectionError("too many diagnostic directories")
        with os.scandir(directory) as entries:
            for entry in entries:
                if (entry.name in {".", ".."}
                        or re.fullmatch(r"[A-Za-z0-9._~+=-]{1,240}", entry.name) is None
                        or entry.is_symlink()):
                    raise CollectionError("unsafe diagnostic member")
                path = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    checked_directory(path)
                    pending.append(path)
                    if directories + len(pending) > file_limit:
                        raise CollectionError("too many diagnostic directories")
                    continue
                if len(files) >= file_limit:
                    raise CollectionError("too many diagnostic files")
                try:
                    data = regular_bytes(path, max_bytes=min(byte_limit, max(0, total_limit - total)))
                except ValueError as error:
                    raise CollectionError("unsafe or excessive diagnostic file") from error
                total += len(data)
                if total > total_limit:
                    raise CollectionError("diagnostics are too large")
                files[path.relative_to(root).as_posix()] = data
    return files


def preview_files(root):
    files = diagnostic_tree(root, MAX_PREVIEW_FILES, MAX_PREVIEW_BYTES, MAX_PREVIEW_TOTAL_BYTES)
    for name, data in files.items():
        if name not in PREVIEW_NAMES or not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise CollectionError("unexpected layout preview")
    return files


def prepare_simulator_for_preview(source, udid, log, manifest, environment):
    """Ensure only the selected simulator is ready before resolving its app container."""
    raw = run_step("simulator-state", ["xcrun", "simctl", "list", "devices", "--json"],
                   source, log, manifest, environment, capture=True,
                   capture_limit=MAX_SIMULATOR_STATE_BYTES)
    try:
        listing = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as error:
        raise CollectionError("invalid simulator state") from error
    devices_by_runtime = listing.get("devices") if isinstance(listing, dict) else None
    if not isinstance(devices_by_runtime, dict):
        raise CollectionError("invalid simulator state")
    matches = []
    for devices in devices_by_runtime.values():
        if not isinstance(devices, list):
            continue
        matches.extend(device for device in devices
                       if isinstance(device, dict) and device.get("udid") == udid)
    if len(matches) != 1:
        raise CollectionError("selected simulator state is unavailable")
    state = matches[0].get("state")
    if state == "Booted":
        return
    if state != "Shutdown":
        raise CollectionError("selected simulator state is not ready")
    try:
        run_step("simulator-boot", ["xcrun", "simctl", "boot", udid],
                 source, log, manifest, environment)
        run_step("simulator-bootstatus", ["xcrun", "simctl", "bootstatus", udid, "-b"],
                 source, log, manifest, environment)
    except Exception as error:
        raise CollectionError("selected simulator failed to boot") from error


def collect_previews(source, udid, log, manifest, environment):
    manifest["preview_collection_failed"] = False
    def collect():
        prepare_simulator_for_preview(source, udid, log, manifest, environment)
        raw = run_step("simulator-preview-container", ["xcrun", "simctl", "get_app_container", udid,
                       "app.jinror.iphone", "data"], source, log, manifest, environment, capture=True)
        try:
            container = Path(raw.decode("utf-8").strip())
        except UnicodeError as error:
            raise CollectionError("invalid preview container encoding") from error
        home = Path(environment["HOME"]).resolve()
        applications = home / "Library/Developer/CoreSimulator/Devices" / udid / "data/Containers/Data/Application"
        if not container.is_absolute() or container.parent != applications:
            raise CollectionError("preview container is outside selected simulator")
        checked_directory(container)
        files = preview_files(container / "tmp/JinrorLayoutPreviews")
        if not files:
            raise FileNotFoundError("no layout previews were produced")
        output = source / "build/layout-previews"
        checked_directory(output, allow_missing=True)
        output.mkdir(parents=True, exist_ok=True)
        if any(output.iterdir()):
            raise CollectionError("preview output must be empty")
        for name, data in files.items():
            with open(output / name, "xb") as stream:
                stream.write(data)
    try:
        run_operation("layout-preview-collection", collect, log, manifest)
    except Exception:
        manifest["preview_collection_failed"] = True
        raise


def collect_xctest_summary(source, log, manifest, environment):
    bundle = source / "build/Tests.xcresult"
    output = source / "build/test-diagnostics/results.json"
    manifest["xcresult_summary_available"] = False
    commands = (
        ("xcresult-summary", ["xcrun", "xcresulttool", "get", "test-results", "summary", "--path", str(bundle)]),
        ("xcresult-legacy-summary", ["xcrun", "xcresulttool", "get", "object", "--legacy", "--path", str(bundle), "--format", "json"]),
    )
    for name, command in commands:
        def export():
            result, data = bounded_capture(command, environment, log, source, max_bytes=MAX_JSON_BYTES)
            log.write(data.decode("utf-8", errors="replace"))
            log.flush()
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, command)
            try:
                summary = json.loads(data.decode("utf-8"))
            except (UnicodeError, ValueError) as error:
                raise CollectionError("invalid XCTest summary") from error
            if not isinstance(summary, dict):
                raise CollectionError("XCTest summary must be an object")
            checked_directory(output.parent, allow_missing=True)
            output.parent.mkdir(parents=True, exist_ok=True)
            with open(output, "xb") as stream:
                stream.write(data)
        try:
            run_operation(name, export, log, manifest)
            manifest["xcresult_summary_available"] = True
            break
        except CollectionError:
            raise
        except Exception:
            traceback.print_exc(file=log)


def shutdown_simulator(source, udid, log, manifest, environment):
    """Shut down the selected device unless it is already shut down."""
    state = None
    try:
        raw = run_step("simulator-shutdown-state", ["xcrun", "simctl", "list", "devices", "--json"],
                       source, log, manifest, environment, capture=True,
                       capture_limit=MAX_SIMULATOR_STATE_BYTES)
        listing = json.loads(raw.decode("utf-8"))
        devices_by_runtime = listing.get("devices") if isinstance(listing, dict) else None
        if not isinstance(devices_by_runtime, dict):
            raise ValueError("invalid simulator state")
        matches = []
        for devices in devices_by_runtime.values():
            if isinstance(devices, list):
                matches.extend(device for device in devices
                               if isinstance(device, dict) and device.get("udid") == udid)
        if len(matches) == 1:
            state = matches[0].get("state")
    except Exception:
        traceback.print_exc(file=log)
    if state != "Shutdown":
        try:
            run_step("simulator-shutdown", ["xcrun", "simctl", "shutdown", udid],
                     source, log, manifest, environment)
        except subprocess.CalledProcessError as error:
            # A concurrent shutdown is the one idempotent CoreSimulator result.
            if error.returncode != 149:
                raise
            for item in reversed(manifest["steps"]):
                if item["name"] == "simulator-shutdown":
                    item["status"] = "success"
                    break


def select_ipad(source, log, manifest, environment):
    sdk = manifest.get("toolchain", {}).get("simulator_sdk", "")
    if not isinstance(sdk, str) or not re.fullmatch(r"\d+(?:\.\d+){0,2}", sdk):
        raise ValueError("selected simulator SDK is unavailable")
    sdk_version = tuple(map(int, sdk.split(".")))
    raw = run_step("simulator-list", ["xcrun", "simctl", "list", "devices", "available", "--json"],
                   source, log, manifest, environment, capture=True, capture_limit=MAX_SIMULATOR_STATE_BYTES)
    candidates = []
    for runtime, devices in json.loads(raw)["devices"].items():
        match = re.search(r"\.iOS-(\d+(?:-\d+)*)$", runtime)
        if not match:
            continue
        version = tuple(map(int, match.group(1).split("-")))
        for device in devices:
            if version == sdk_version and version >= (16,) and device.get("isAvailable") is True and device.get("name", "").startswith("iPad"):
                candidates.append((version, device["udid"]))
    if not candidates:
        raise ValueError("an available iPad simulator matching the selected SDK is required")
    return "platform=iOS Simulator,id=" + max(candidates)[1]


def prepare_simulator_for_ui_tests(source, udid, log, manifest, environment):
    """Boot and wait for the selected UI-test destination before one test run."""
    raw = run_step("simulator-test-state", ["xcrun", "simctl", "list", "devices", "--json"],
                   source, log, manifest, environment, capture=True,
                   capture_limit=MAX_SIMULATOR_STATE_BYTES)
    listing = json.loads(raw.decode("utf-8"))
    devices_by_runtime = listing.get("devices") if isinstance(listing, dict) else None
    if not isinstance(devices_by_runtime, dict):
        raise ValueError("invalid UI-test simulator state")
    matches = []
    for devices in devices_by_runtime.values():
        if isinstance(devices, list):
            matches.extend(device for device in devices
                           if isinstance(device, dict) and device.get("udid") == udid)
    if len(matches) != 1 or matches[0].get("state") not in ("Shutdown", "Booted"):
        raise ValueError("selected UI-test simulator state is unavailable")
    if matches[0]["state"] == "Shutdown":
        run_step("simulator-test-boot", ["xcrun", "simctl", "boot", udid],
                 source, log, manifest, environment)
    run_step("simulator-test-bootstatus", ["xcrun", "simctl", "bootstatus", udid, "-b"],
             source, log, manifest, environment)


def verify_ui_summary(source, manifest):
    if not manifest.get("xcresult_summary_available"):
        raise ValueError("missing UI test summary")
    summary = json.loads(regular_bytes(source / "build/test-diagnostics/results.json", max_bytes=MAX_JSON_BYTES))
    expected = {"totalTestCount": 5, "passedTests": 5, "failedTests": 0, "skippedTests": 0, "expectedFailures": 0}
    if summary.get("result") != "Passed" or any(type(summary.get(k)) is not int or summary[k] != v
                                               for k, v in expected.items()):
        raise ValueError("expected exactly five passing UI tests")
    if not (source / "build/Tests.xcresult/Info.plist").is_file():
        raise ValueError("missing UI test bundle")


def run_private(source, log, manifest, environment):
    def step(name, command, capture=False):
        return run_step(name, command, source, log, manifest, environment, capture)

    diagnostic = manifest.get("test_suite") == "reachability"
    protocol_steps = ("swift-tests", "python-tests", "project-generation", "simulator-selection", "simulator-tests")
    if diagnostic:
        protocol_steps += ("verify-ui-summary",)
    archive_steps = ("native-preflight", "native-configuration", "native-build", "archive-project-generation",
                     "archive", "package", "ipa-verification")
    manifest["groups"] = []

    def skip_steps(names):
        observed = {item["name"] for item in manifest["steps"]}
        manifest["steps"].extend({"name": name, "status": "skipped"} for name in names if name not in observed)

    def group(name, names, action, skip=False):
        item = {"name": name, "status": "skipped" if skip else "failure"}
        manifest["groups"].append(item)
        if skip:
            skip_steps(names)
            return None
        try:
            action()
            item["status"] = "success"
            return None
        except CleanupError:
            raise
        except Exception as error:
            traceback.print_exc(file=log)
            return error
        finally:
            skip_steps(names)

    def protocol():
        if not diagnostic:
            step("swift-tests", ["swift", "test", "--package-path", "Packages/JinrorCore"])
            step("python-tests", ["python3", "-m", "unittest", "discover", "-s", "scripts/tests", "-v"])
        (source / "build/native/licenses/NativeThirdPartyNotices").mkdir(parents=True, exist_ok=True)
        step("project-generation", ["xcodegen", "generate", "--spec", "project.yml"])
        if diagnostic:
            destination = run_operation("simulator-selection", lambda: select_ipad(source, log, manifest, environment),
                                        log, manifest)
        else:
            destination = step("simulator-selection", ["python3", "scripts/select-simulator.py"], capture=True).decode("utf-8").strip()
        simulator = re.fullmatch(r"platform=iOS Simulator,id=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
                                 r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", destination)
        if simulator is None:
            raise ValueError("invalid simulator destination")
        udid = simulator.group(1)
        try:
            if diagnostic:
                prepare_simulator_for_ui_tests(source, udid, log, manifest, environment)
            scheme = "JinrorReachabilityUI" if diagnostic else "Jinror"
            step("simulator-tests", ["xcodebuild", "test", "-project", "Jinror.xcodeproj", "-scheme", scheme,
                                     "-destination", destination, "-resultBundlePath", "build/Tests.xcresult",
                                     "-derivedDataPath", "build/SimulatorDerivedData",
                                     "-parallel-testing-enabled", "NO", "-maximum-concurrent-test-simulator-destinations", "1",
                                     "CODE_SIGNING_ALLOWED=NO"])
        finally:
            test_error = sys.exc_info()[1]
            collection_error = None
            collectors = []
            if not diagnostic:
                collectors.append(lambda: collect_previews(source, udid, log, manifest, environment))
            collectors.append(lambda: collect_xctest_summary(source, log, manifest, environment))
            for collector in collectors:
                try:
                    collector()
                except CollectionError as error:
                    collection_error = error
                    traceback.print_exc(file=log)
                except Exception:
                    # Missing optional tools/container are diagnostic failures;
                    # the original compile/test result remains authoritative.
                    traceback.print_exc(file=log)
            try:
                shutdown_simulator(source, udid, log, manifest, environment)
            except BaseException as error:
                traceback.print_exc(file=log)
                shutdown_error = error
            else:
                shutdown_error = None
            try:
                step("simulator-erase", ["xcrun", "simctl", "erase", udid])
            except BaseException as error:
                raise CleanupError("simulator cleanup failed") from error
            if test_error is None and shutdown_error is not None:
                raise shutdown_error
            if collection_error is not None and test_error is None:
                raise collection_error
        if diagnostic:
            run_operation("verify-ui-summary", lambda: verify_ui_summary(source, manifest), log, manifest)

    def archive():
        step("native-preflight", ["bash", "Native/tests/build-preflight.sh"])
        step("native-configuration", ["bash", "Native/tests/build-configuration.sh"])
        step("native-build", ["bash", "scripts/build-native.sh"])
        step("archive-project-generation", ["xcodegen", "generate", "--spec", "project.yml"])
        step("archive", ["xcodebuild", "archive", "-project", "Jinror.xcodeproj", "-scheme", "Jinror",
                         "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS",
                         "-derivedDataPath", "build/ArchiveDerivedData", "-archivePath", "build/Jinror.xcarchive",
                         "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO"])
        step("package", ["bash", "scripts/package-ipa.sh"])
        step("ipa-verification", ["python3", "scripts/verify_ipa.py", "build/Jinror.ipa"])
        if not (source / "build/Jinror.ipa").is_file():
            raise ValueError("IPA was not produced")

    def prepare_diagnostics():
        # A reviewed archive can still contain stale generated files. Never
        # describe those as diagnostics captured from this invocation.
        checked_directory(source / "build", allow_missing=True)
        for relative in ("build/layout-previews", "build/test-diagnostics"):
            path = source / relative
            checked_directory(path, allow_missing=True)
            if path.exists() and any(path.iterdir()):
                raise CollectionError("diagnostic output must be empty")
        bundle = source / "build/Tests.xcresult"
        if bundle.exists() or bundle.is_symlink():
            raise CollectionError("test result bundle must not preexist")

    protocol_name = "ui-diagnostics" if diagnostic else "protocol-and-app-tests"
    try:
        run_operation("diagnostic-preparation", prepare_diagnostics, log, manifest)
        inspect_toolchain(source, log, manifest, environment)
        step("dependencies", ["brew", "install", "cmake", "ninja", "xcodegen", "openssl@3", "zlib"])
    except Exception:
        group(protocol_name, protocol_steps, protocol, skip=True)
        group("native-runtime", ("runtime-tests",), lambda: None, skip=True)
        group("iphone-ipa", archive_steps, archive, skip=True)
        raise
    protocol_error = group(protocol_name, protocol_steps, protocol)
    runtime_error = group("native-runtime", ("runtime-tests",),
                          lambda: step("runtime-tests", ["bash", "Native/tests/preconnect-runtime.sh"]), skip=diagnostic)
    archive_error = group("iphone-ipa", archive_steps, archive,
                          skip=diagnostic or protocol_error is not None or runtime_error is not None)
    for error in (protocol_error, runtime_error, archive_error):
        if error is not None:
            raise error


def regular_bytes(path, max_bytes=MAX_IPA_BYTES):
    checked_directory(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("artifact must be a standalone regular file")
    if info.st_size > max_bytes:
        raise ValueError("artifact is too large")
    # The source process has ended. Refuse symbolic links at the final open too.
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as stream:
        actual = os.fstat(stream.fileno())
        if ((actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1):
            raise ValueError("artifact changed during collection")
        if actual.st_size > max_bytes:
            raise ValueError("artifact is too large")
        data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("artifact is too large")
        return data


def input_fingerprint(path, max_bytes=None):
    # These checks detect changes to known inputs at the trust boundary. They
    # are not a sandbox against arbitrary code running as this same runner user.
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError("invalid integrity input")
    for component in (path, *path.parents):
        info = component.lstat()
        if (stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise ValueError("integrity input must not contain links")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("integrity input must be a standalone regular file")
    if max_bytes is not None and info.st_size > max_bytes:
        raise ValueError("integrity input is too large")
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(descriptor, "rb") as stream:
        actual = os.fstat(stream.fileno())
        if ((actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)
                or not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1):
            raise ValueError("integrity input changed")
        if max_bytes is not None and actual.st_size > max_bytes:
            raise ValueError("integrity input is too large")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = stream.read(1024 * 1024 if max_bytes is None else min(1024 * 1024, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError("integrity input is too large")
            digest.update(chunk)
    return digest.hexdigest()


def verify_inputs(recipient, age, age_fingerprint):
    if (input_fingerprint(recipient, max_bytes=16384) != EXPECTED_RECIPIENT_SHA256
            or input_fingerprint(age) != age_fingerprint):
        raise ValueError("integrity input changed")


def make_payload(manifest, log_path, source):
    files = {"logs/build.log": regular_bytes(log_path, max_bytes=MAX_LOG_BYTES)}
    manifest["artifacts"] = []
    if source is not None:
        checked_directory(source / "build", allow_missing=True)
        artifact = source / "build/Jinror.ipa"
        verified_ipa = any(item.get("name") == "ipa-verification" and item.get("status") == "success"
                           for item in manifest.get("steps", []))
        if verified_ipa:
            data = regular_bytes(artifact, max_bytes=MAX_IPA_BYTES)
            files["artifacts/Jinror.ipa"] = data
            manifest["artifacts"].append({"path": "artifacts/Jinror.ipa", "bytes": len(data),
                                          "sha256": hashlib.sha256(data).hexdigest()})
        previews = source / "build/layout-previews"
        if previews.exists() or previews.is_symlink():
            for name, data in preview_files(previews).items():
                files["diagnostics/layout-previews/" + name] = data
        summary = source / "build/test-diagnostics/results.json"
        checked_directory(summary.parent, allow_missing=True)
        if summary.exists() or summary.is_symlink():
            data = regular_bytes(summary, max_bytes=MAX_JSON_BYTES)
            json.loads(data)
            files["diagnostics/test-diagnostics/results.json"] = data
        bundle = source / "build/Tests.xcresult"
        if (manifest.get("test_suite") == "reachability" or manifest.get("status") == "failure"
                or manifest.get("xcresult_summary_available") is False
                or manifest.get("preview_collection_failed") is True
                ) and (bundle.exists() or bundle.is_symlink()):
            for name, data in diagnostic_tree(bundle, MAX_XCRESULT_FILES,
                    MAX_XCRESULT_FILE_BYTES, MAX_DIAGNOSTIC_BYTES).items():
                files["diagnostics/Tests.xcresult/" + name] = data
        diagnostics = [data for name, data in files.items() if name.startswith("diagnostics/")]
        if sum(map(len, diagnostics)) > MAX_DIAGNOSTIC_BYTES:
            raise CollectionError("diagnostics are too large")
    if len(files) > MAX_XCRESULT_FILES + MAX_PREVIEW_FILES + 3 or sum(map(len, files.values())) > MAX_PAYLOAD_BYTES:
        raise CollectionError("payload is too large")
    # A manifest cannot contain its own cryptographic hash. Every collected
    # input file is recorded; the enclosing age artifact protects the manifest.
    manifest["files"] = [{"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                         for name, data in sorted(files.items())]
    files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(data))
    payload = output.getvalue()
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise CollectionError("payload is too large")
    return payload


def parse_arguments(arguments):
    parser = QuietParser(add_help=False)
    parser.add_argument("--mode", default="sample-success")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--event-file")
    parser.add_argument("--recipient-file", required=True)
    parser.add_argument("--workspace", required=True)
    args = parser.parse_args(arguments)
    args.test_suite = "standard"
    if args.event_file:
        if args.source_sha:
            raise ValueError("source SHA supplied twice")
        with open(args.event_file, encoding="utf-8") as event:
            inputs = json.load(event).get("inputs", {})
            args.source_sha = inputs.get("source_sha", "")
            args.test_suite = inputs.get("test_suite", "standard")
    if args.test_suite != "standard" and (args.mode != "private" or args.test_suite != "reachability"):
        raise ValueError("invalid test suite")
    if args.mode not in {"sample-success", "sample-failure", "private"}:
        raise ValueError("invalid mode")
    if args.mode == "private" and not re.fullmatch(r"[0-9a-fA-F]{40}", args.source_sha):
        raise ValueError("full source SHA required")
    if (os.environ.get("GITHUB_ACTOR") != OWNER
            or os.environ.get("GITHUB_TRIGGERING_ACTOR") != OWNER
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_WORKFLOW_REF") != WORKFLOW_REF
            or os.environ.get("GITHUB_REPOSITORY_OWNER") != OWNER
            or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY):
        raise ValueError("owner-only execution")
    return args


def main(arguments=None):
    scratch = None
    partial = None
    final = None
    print("stage: validation", flush=True)
    try:
        args = parse_arguments(arguments)
        if args.mode == "private":
            source_token = os.environ.pop("JINROR_SOURCE_READ_TOKEN", None)
            os.environ.pop("GH_TOKEN", None)
            os.environ.pop("GITHUB_TOKEN", None)
        github_output = os.environ.get("GITHUB_OUTPUT")
        recipient = Path(args.recipient_file).absolute()
        if input_fingerprint(recipient, max_bytes=16384) != EXPECTED_RECIPIENT_SHA256:
            raise ValueError("invalid recipient file")
        environment = child_environment()
        selected_age = shutil.which(os.environ.get("AGE_BIN", "age"), path=environment.get("PATH"))
        if selected_age is None:
            raise ValueError("encryption tool unavailable")
        age = str(Path(selected_age).absolute())
        age_fingerprint = input_fingerprint(age)
        version, version_output = bounded_capture([age, "--version"], environment, subprocess.DEVNULL)
        if version.returncode or version_output.strip() != b"v1.4.0":
            raise ValueError("age v1.4.0 required")
        verify_inputs(recipient, age, age_fingerprint)
        workspace = Path(args.workspace).absolute()
        workspace.mkdir(parents=True, exist_ok=True)
        if workspace.is_symlink() or any(workspace.iterdir()):
            raise ValueError("workspace must be empty")
        output = workspace / "output"
        output.mkdir(mode=0o700)
        final = output / "payload.tar.age"
        partial = output / "payload.tar.age.partial"
        scratch = Path(tempfile.mkdtemp(prefix="private-", dir=workspace))
        scratch.chmod(0o700)
        temporary = scratch / "tmp"
        temporary.mkdir(mode=0o700)
        build_environment = {**environment, "TMPDIR": str(temporary),
                             "TMP": str(temporary), "TEMP": str(temporary)}
        manifest = {
            "schema": 1, "mode": args.mode, "status": "failure", "steps": [],
            "source_repository": SOURCE_REPOSITORY if args.mode == "private" else None,
            "source_sha": args.source_sha.lower() if args.mode == "private" else None,
            "repository": REPOSITORY, "run_id": os.environ.get("GITHUB_RUN_ID"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "workflow": os.environ.get("GITHUB_WORKFLOW"),
            "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF"),
            "workflow_sha": os.environ.get("GITHUB_WORKFLOW_SHA"),
            "automation_checkout_sha": os.environ.get("GITHUB_SHA"),
        }
        log_path = scratch / "build.log"
        if args.test_suite == "reachability":
            manifest["test_suite"] = args.test_suite
        source = None
        with open(log_path, "w", encoding="utf-8", errors="replace") as log:
            try:
                if args.mode == "private":
                    print("stage: source", flush=True)
                    fetch = {"name": "source", "status": "failure"}
                    manifest["steps"].append(fetch)
                    # This is the only source credential lookup, and happens only
                    # after input validation. It never reaches any child process.
                    try:
                        if not source_token:
                            raise ValueError("source credential unavailable")
                        archive = scratch / "source.tar.gz"
                        download_source(args.source_sha.lower(), source_token, archive)
                    finally:
                        del source_token
                    extracted = scratch / "source"
                    manifest["source_archive_sha256"] = input_fingerprint(archive, max_bytes=MAX_SOURCE_BYTES)
                    extracted.mkdir()
                    source = extract_source(archive, extracted)
                    archive.unlink()
                    fetch["status"] = "success"
                    run_private(source, log, manifest, build_environment)
                else:
                    run_sample(args.mode, scratch, log, manifest, build_environment)
                manifest["status"] = "success"
            except CleanupError:
                raise
            except BaseException:
                # Diagnostics (including download errors) are private, never a
                # traceback or exception interpolation in the public output.
                traceback.print_exc(file=log)
        print("stage: packaging", flush=True)
        payload = make_payload(manifest, log_path, source)
        # Cleanup is a gate: no ciphertext is publishable if private cleanup
        # failed. The tar stays in memory and is sent to age through stdin.
        shutil.rmtree(scratch)
        scratch = None
        print("stage: encryption", flush=True)
        if output.is_symlink() or not output.is_dir() or any(output.iterdir()):
            raise ValueError("output directory must be empty and regular")
        verify_inputs(recipient, age, age_fingerprint)
        subprocess.run([age, "--encrypt", "-R", str(recipient), "-o", str(partial), "-"],
                       input=payload, env=environment, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
        verify_inputs(recipient, age, age_fingerprint)
        if not partial.is_file() or partial.is_symlink() or not partial.stat().st_size:
            raise ValueError("encrypted output unavailable")
        partial.replace(final)
        if github_output:
            with open(github_output, "a", encoding="utf-8") as command_file:
                command_file.write("payload_ready=true\n")
        print("result: " + manifest["status"], flush=True)
        return 0 if manifest["status"] == "success" else 1
    except BaseException:
        # Cleanup errors also stay generic. No failed path may leave an
        # uploadable artifact. No subprocess is permitted to inherit stderr.
        for path in (partial, final):
            if path is not None:
                try:
                    path.unlink(missing_ok=True)
                except BaseException:
                    pass
        print("result: failure", flush=True)
        return 1
    finally:
        if "source_token" in locals():
            del source_token
        if scratch is not None:
            try:
                shutil.rmtree(scratch)
            except BaseException:
                pass


if __name__ == "__main__":
    sys.exit(main())
