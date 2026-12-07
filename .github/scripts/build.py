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
MAX_LOG_BYTES = 64 * 1024 * 1024
MAX_IPA_BYTES = 1024 * 1024 * 1024


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid arguments")


class CleanupError(RuntimeError):
    """A privacy cleanup failure forbids packaging or artifact upload."""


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


def bounded_capture(command, environment, stderr, cwd=None):
    # Child output goes to disk rather than an unbounded PIPE allocation. Only
    # the bounded result is read into memory; excess output fails closed.
    with tempfile.TemporaryFile(dir=environment.get("TMPDIR")) as capture:
        result = subprocess.run(command, cwd=cwd, env=environment, stdout=capture,
                                stderr=stderr, check=False)
        capture.flush()
        if os.fstat(capture.fileno()).st_size > MAX_CAPTURE_BYTES:
            raise ValueError("captured output is too large")
        capture.seek(0)
        output = capture.read(MAX_CAPTURE_BYTES + 1)
        if len(output) > MAX_CAPTURE_BYTES:
            raise ValueError("captured output is too large")
    return result, output


def run_step(name, command, cwd, log, manifest, environment, capture=False):
    print("stage: " + name, flush=True)
    item = {"name": name, "status": "failure"}
    manifest["steps"].append(item)
    log.write("\n== " + name + " ==\n")
    log.flush()
    if capture:
        result, output = bounded_capture(command, environment, log, cwd)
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


def run_private(source, log, manifest, environment):
    def step(name, command, capture=False):
        return run_step(name, command, source, log, manifest, environment, capture)

    step("dependencies", ["brew", "install", "cmake", "ninja", "xcodegen", "openssl@3", "zlib"])
    step("swift-tests", ["swift", "test", "--package-path", "Packages/JinrorCore"])
    step("python-tests", ["python3", "-m", "unittest", "discover", "-s", "scripts/tests", "-v"])
    (source / "build/native/licenses/NativeThirdPartyNotices").mkdir(parents=True, exist_ok=True)
    step("project-generation", ["xcodegen", "generate", "--spec", "project.yml"])
    raw_destination = step("simulator-selection", ["python3", "scripts/select-simulator.py"], capture=True)
    if len(raw_destination) > 4096:
        raise ValueError("invalid simulator destination")
    destination = raw_destination.decode("utf-8").strip()
    simulator = re.fullmatch(r"platform=iOS Simulator,id=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
                             r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", destination)
    if simulator is None:
        raise ValueError("invalid simulator destination")
    udid = simulator.group(1)
    try:
        step("simulator-tests", ["xcodebuild", "test", "-project", "Jinror.xcodeproj", "-scheme", "Jinror",
                                 "-destination", destination, "-resultBundlePath", "build/Tests.xcresult",
                                 "-derivedDataPath", "build/SimulatorDerivedData",
                                 "CODE_SIGNING_ALLOWED=NO"])
    finally:
        try:
            step("simulator-shutdown", ["xcrun", "simctl", "shutdown", udid])
        except BaseException:
            # A compile failure may leave the device already shut down. Keep
            # that diagnostic private; successful erase is the cleanup gate.
            traceback.print_exc(file=log)
        try:
            step("simulator-erase", ["xcrun", "simctl", "erase", udid])
        except BaseException as error:
            raise CleanupError("simulator cleanup failed") from error
    step("runtime-tests", ["bash", "Native/tests/preconnect-runtime.sh"])
    step("native-preflight", ["bash", "Native/tests/build-preflight.sh"])
    step("native-configuration", ["bash", "Native/tests/build-configuration.sh"])
    step("native-build", ["bash", "scripts/build-native.sh"])
    step("archive-project-generation", ["xcodegen", "generate", "--spec", "project.yml"])
    step("archive", ["xcodebuild", "archive", "-project", "Jinror.xcodeproj", "-scheme", "Jinror",
                     "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS",
                     "-derivedDataPath", "build/ArchiveDerivedData",
                     "-archivePath", "build/Jinror.xcarchive", "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO"])
    step("package", ["bash", "scripts/package-ipa.sh"])
    step("ipa-verification", ["python3", "scripts/verify_ipa.py", "build/Jinror.ipa"])
    if not (source / "build/Jinror.ipa").is_file():
        raise ValueError("IPA was not produced")


def regular_bytes(path, max_bytes=MAX_IPA_BYTES):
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
        if source.is_symlink() or (source / "build").is_symlink():
            raise ValueError("artifact parent must not be a link")
        artifact = source / "build/Jinror.ipa"
        if artifact.exists() or artifact.is_symlink():
            data = regular_bytes(artifact, max_bytes=MAX_IPA_BYTES)
            files["artifacts/Jinror.ipa"] = data
            manifest["artifacts"].append({"path": "artifacts/Jinror.ipa", "bytes": len(data),
                                          "sha256": hashlib.sha256(data).hexdigest()})
    files["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = 0o600
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def parse_arguments(arguments):
    parser = QuietParser(add_help=False)
    parser.add_argument("--mode", default="sample-success")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--event-file")
    parser.add_argument("--recipient-file", required=True)
    parser.add_argument("--workspace", required=True)
    args = parser.parse_args(arguments)
    if args.event_file:
        if args.source_sha:
            raise ValueError("source SHA supplied twice")
        with open(args.event_file, encoding="utf-8") as event:
            args.source_sha = json.load(event).get("inputs", {}).get("source_sha", "")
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
            "workflow_sha": os.environ.get("GITHUB_SHA"),
        }
        log_path = scratch / "build.log"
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
