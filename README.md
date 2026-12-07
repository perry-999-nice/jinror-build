# Encrypted manual builds

This repository contains generic build automation and an age public recipient.
Application source stays in the private `perry-999-nice/jinror` repository. Only
the repository owner can run this workflow, using **Actions → Encrypted build →
Run workflow**. There are no automatic triggers, caches, releases, or Apple
signing credentials.

Use `sample-success` first, then `sample-failure`. Samples never look up a source
credential or fetch private source. Both run a child process that emits an
unmasked synthetic marker to stdout and stderr and attempts GitHub file-command
writes. The public driver output contains fixed stage names and a result only.
The failure sample intentionally leaves the workflow red and still uploads an
encrypted diagnostic artifact.

For a real build, set the repository Actions secret `JINROR_SOURCE_READ_TOKEN`
to a fine-grained token that selects **only** `perry-999-nice/jinror` with
**Contents: read-only** access (plus GitHub's required metadata access). Select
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
`artifacts/Jinror.ipa`. No source, build scripts, xcresult, cache, or signing
material is included. Manifest provenance includes the actual source SHA,
workflow, run, completed step statuses, and IPA SHA-256 and size. Layout PNG collection is omitted.
Plaintext temporary data must be removed before encryption; cleanup or
encryption failure disables artifact upload. Keep the private age identity
outside this repository. GitHub still controls the hosted runner; encryption
protects the uploaded result, not execution from GitHub itself.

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
`GITHUB_ACTOR` and `GITHUB_REPOSITORY_OWNER` to `perry-999-nice` and
`GITHUB_REPOSITORY` to `perry-999-nice/jinror-build`. Run:

```sh
python3 -B .github/scripts/build.py --mode sample-success \
  --recipient-file recipient.txt --workspace /path/to/new-empty-workspace
```

The publication file allowlist is exactly `.github/scripts/build.py`,
`.github/workflows/build.yml`, `README.md`, and `recipient.txt`.
