# Encrypted manual builds

This repository contains generic build automation and an age public recipient.
Application source stays in the private `perry-999-nice/jinror` repository. Only
the repository owner can run or rerun this workflow from `main`, using
**Actions → Encrypted build → Run workflow**. Select branch `main`; the driver
also verifies the manual event, original actor, rerun actor and workflow ref
before accessing a source credential. There are no automatic triggers, caches, releases, or Apple
signing credentials.

Public regression tests run before any private source is accessed. Only use
the current reviewed workflow on `main`; old runs retain their old workflow
and must not be used as a substitute for the hardened version.

Use `sample-success` first, then `sample-failure`. Samples never look up a source
credential or fetch private source. Both run a child process that emits an
unmasked synthetic marker to stdout and stderr and attempts GitHub file-command
writes. The public driver output contains fixed stage names and a result only.
The failure sample intentionally leaves the workflow red and still uploads an
encrypted diagnostic artifact.

For a real build, set the repository Actions secret `JINROR_SOURCE_READ_TOKEN`
to a fine-grained token that selects **only** `perry-999-nice/jinror` with
**Contents: read-only** access (plus GitHub's required metadata access), with
a short expiration. Rotating a token does not itself narrow its permissions. Select
`private` and enter a complete 40-character source commit SHA. The credential
is used only for an HTTPS source archive fetch. Redirects are limited to GitHub
API and codeload hosts. Build subprocesses receive a minimal environment with
no source token, GitHub token, file-command path, artifact runtime token, or
OIDC token. Detailed command output and exceptions are captured privately.

Private builds retain the Swift, Python, simulator, FreeRDP runtime, native
preflight/configuration, device archive, packaging, and IPA verification steps.
Their results are recorded from this run; no previous checks are synthesized.
The IPA is unsigned and needs an appropriate separate installation/signing
method.

The only uploaded file is `output/payload.tar.age`, retained for one day. Decrypt
it with age v1.4.0 and your local identity, then open the resulting tar archive:

```sh
age --decrypt -i /path/to/local-identity.txt -o payload.tar payload.tar.age
tar -tf payload.tar
```

The archive contains `manifest.json`, `logs/build.log`, and, when produced,
`artifacts/Jinror.ipa`. No source tree, build scripts, xcresult, cache, or signing
material is intentionally collected. Detailed logs can contain source diagnostics
and therefore also remain encrypted. Manifest provenance includes the actual source SHA,
workflow, run, completed step statuses, and IPA SHA-256 and size. Layout PNG collection is omitted.
Plaintext temporary data must be removed before encryption; cleanup or
encryption failure disables artifact upload. Keep the private age identity
outside this repository. GitHub still controls the hosted runner; encryption
protects the uploaded result, not execution from GitHub itself.

## Integrity and trust boundary

The existing public recipient is pinned by its SHA-256 fingerprint in the
driver. The recipient and encryption executable are checked before execution,
before encryption and before enabling upload. A mismatch fails closed without
an uploadable result. Legitimate recipient rotation requires updating the
reviewed fingerprint and testing decryption with the new local identity.

These are integrity checks, not a security sandbox. Project scripts and
dependencies execute under the same runner user and can access the network;
malicious code could transmit source directly or interfere with the wrapper.
Run only reviewed source commits and trusted dependencies. The Homebrew tools
and hosted runner image remain updateable inputs; application dependency
versions were not silently changed by this hardening.

Source member count and expanded size, captured simulator output, and collected
log/IPA sizes are limited. Oversized input fails rather than being uploaded.
The limits are 200,000 returned source members and 2 GiB summed source file
payload, 4 KiB captured output, 64 MiB collected log and 1 GiB IPA. Archive
parser metadata is not included in the source limits; the GitHub-generated
archive format remains trusted. These checks do not replace process, disk or
network isolation and do not bound arbitrary background activity.

## Repository settings and acceptance

After code hardening, separately verify these settings in GitHub:

- Protect `main` against force pushes and deletion; use a review process that
  remains workable for the single owner. This README does not enable settings.
- Keep source credentials scoped to `jinror` read-only with an expiration.
  An environment restricted to `main` can provide an additional credential
  boundary, but must be configured and verified before moving the secret.
- Keep the local age identity backed up outside Git. Download encrypted results
  within their one-day retention period.
- Verify success/failure samples and one exact private-source SHA on Actions,
  inspect public logs, and decrypt downloaded artifacts before relying on CI.

Publishing this code does not confirm branch protection, credential settings
or a successful macOS cloud build. Prior public commits also contain the
committer's email; a future noreply setting does not remove historical metadata.

Sample and private build subprocesses use a temporary directory inside the
private scratch tree for `TMPDIR`, `TMP`, and `TEMP`; both Xcode DerivedData
directories also stay inside that tree. After simulator tests, including a
failed test, the driver shuts down and erases only the selected UUID device to
remove app, test, and preview containers. HOME and normal simulator selection
are retained. Shutdown is always attempted and any failure is kept in the
private log. Successful erase is required before upload; an erase failure
disables the artifact, while an already shut-down device still permits an
encrypted build failure log after a successful erase.

For a local sample, install age v1.4.0, set `AGE_BIN` to its executable, and set
`GITHUB_ACTOR`, `GITHUB_TRIGGERING_ACTOR` and `GITHUB_REPOSITORY_OWNER` to
`perry-999-nice`, `GITHUB_REPOSITORY` to `perry-999-nice/jinror-build`,
`GITHUB_EVENT_NAME` to `workflow_dispatch`, `GITHUB_REF` to `refs/heads/main`,
and `GITHUB_WORKFLOW_REF` to
`perry-999-nice/jinror-build/.github/workflows/build.yml@refs/heads/main`. Run:

```sh
python3 -B .github/scripts/build.py --mode sample-success \
  --recipient-file recipient.txt --workspace /path/to/new-empty-workspace
```

The publication file allowlist is exactly `.github/scripts/build.py`,
`.github/workflows/build.yml`, `.github/tests/test_driver.py`,
`.github/tests/test_hardening.py`, `README.md`, and `recipient.txt`.
