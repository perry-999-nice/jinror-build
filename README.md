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

The archive contains `manifest.json`, `logs/build.log`, and, after successful IPA
verification, `artifacts/Jinror.ipa`. SwiftUI layout PNGs and XCTest diagnostic
JSON are collected before the selected simulator is erased; a failed test may
also include its bounded xcresult bundle. All diagnostic content stays inside
the encrypted archive. No source tree, build scripts, cache, or signing material
is intentionally collected. Detailed logs and diagnostic bundles may contain
source excerpts; never upload a decrypted result to this public repository.
Manifest provenance distinguishes private source, executed public workflow,
automation checkout, run/attempt, real step outcomes and collected file hashes.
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
payload, normally 4 KiB captured output, 64 MiB collected log and 1 GiB IPA.
Diagnostic export has separate bounds: 8 MiB JSON, 16 MiB per PNG and 128 MiB
of PNGs; a failed xcresult has bounded file count, per-file size and a 512 MiB
combined diagnostic allowance. Total collected payload is capped at 2 GiB. Archive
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

Only generic automation, its tests, this README and the public recipient belong
in this repository. Do not add application source, decrypted diagnostics, the
private identity, or a source credential.

## Independent execution and retained coverage

Start **this repository's** `Encrypted build` workflow manually on reviewed
`main`. It does not invoke or wait for a private-repository run. A private caller
of a public reusable workflow still has caller billing and is not an alternative
to this independent entry point. GitHub's current documentation says standard
public-repository runners are free; larger runners have different billing.
This workflow uses the standard Intel `macos-15-intel` runner, matching the
verified darwin-amd64 age download. Intel host tests and an arm64 iPhoneOS
cross-compile are distinct: the archive still targets device arm64.

References, checked 2026-12-08:

- [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
- [Reusable workflow runner and billing context](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#how-reusable-workflows-use-runners)
- [Standard public runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#standard-github-hosted-runners-for-public-repositories)

The private pipeline's protocol/app tests and native-runtime check originally
used two parallel macOS jobs, followed by a third IPA job. This driver executes
them sequentially on one clean runner and privately records each real result.
The native runtime group is attempted even if the protocol/app group fails;
native device compilation and packaging require both groups to succeed. There
is no equivalent independent-job retry: a fresh run repeats the whole sequence.
The combined timeout is 150 minutes, rather than the original 35/35/90 per-job
limits. Simulator testing explicitly disables parallel test workers so preview
collection and erasure address the selected device, rather than depending on
worker-clone discovery. Host/runtime and device build paths remain separate.
No cache is shared.

Coverage retained: Swift package tests, Python regressions, iPhone simulator
XCTest, real FreeRDP pre-connect regression, native preflight/configuration
checks, checksum-verified native dependency compilation, unsigned iPhoneOS
archive, IPA packaging and arm64/package validation. Application dependency
versions and iOS 16.0 deployment minimum come from the exact private source
commit and are not rewritten by the public driver. Toolchain/SDK versions and
the actual architecture are recorded in the encrypted log, not assumed from
the runner label. The driver requires Xcode 16 or newer for its xcresult export
commands; this is a host-tool requirement and does not raise the app's iOS 16.0
deployment minimum. Hosted images and Homebrew tools remain mutable inputs.

## Provenance, release compatibility and rollback

Record separately the complete private `source_sha`, public `workflow_sha`,
`automation_checkout_sha`, public run ID and attempt. Keep the downloaded
encrypted artifact's GitHub digest and a local SHA-256. After decrypting, verify
each manifest size/hash and require successful simulator/runtime/archive/package
and IPA-validation steps before treating a result as a build candidate.
Configuration lint, Python tests and the two samples are not a real iPhone build.

Historical release helpers in the private repository expect private push runs,
the old three jobs and plaintext artifacts named `Jinror-iPhone-IPA`,
`Jinror-UI-layout-previews` or `iPhone-test-diagnostics`. This public workflow has
event `workflow_dispatch`, job `build` and artifact `encrypted-build`, so those
helpers do not consume it. Their source/run/hash guards must not be relaxed to
accept a public run ID. A future release handoff needs separately reviewed
decryption and provenance validation; this workflow does not publish or modify
Releases or drafts. Keep private legacy workflows manual to avoid duplicate
automatic builds; historical branch snapshots retain historical triggers.

To roll back automation, revert the reviewed change as a new commit on `main`,
then run samples again. Restore private trigger changes only if explicitly
returning to private-runner billing. Never rerun an old public revision as a
substitute for the current credential/log safeguards. Recipient rotation is a
separate action and requires a matching identity and successful decryption test.
