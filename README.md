# Release Replay

A release evidence desk for desktop software. It answers three different questions without confusing them:

1. **Artifact:** Is this the exact installer we meant to ship, and what does Windows report about its signature?
2. **Lifecycle:** Did that revision actually install, launch, upgrade and uninstall on a disposable worker?
3. **Keyboard:** Is there a matching Focus Trail browser regression report?

The dashboard keeps a SHA-256 per revision, so a binary replaced under the same version does not inherit the older run's passing result. SQLite and a loopback-only dashboard keep local data off hosted services.

## Inspect an installer without running it

Python 3.10+; no Python dependencies. On Windows, signature inspection uses the installed PowerShell Authenticode command. Elsewhere, the status is marked unavailable.

```sh
python -m rr inspect path/to/setup.exe --project example --version 1.2.3 --source "Reviewed release" --sha256 EXPECTED_SHA256 --require-signature
python -m rr serve
```

Open **http://127.0.0.1:4187** on the computer running the tool. Pick a project in the filter or use `/api/portfolio` for JSON. Keep the dashboard bound to loopback; do not proxy it to the internet. Use `--db path/to/ledger.sqlite3` before the command to choose a separate evidence ledger.

Preflight exits **0** for a passing policy, **1** for a failed policy, **2** for invalid input/runtime error, and **3** for review or incomplete evidence. Read-only inspection does not declare an installer safe, run it, or prove the installed program's architecture. The PE value is the outer installer stub, not its payload.

## Discover a candidate without downloading it

The [GitHub releases API](https://docs.github.com/en/rest/releases/releases#get-the-latest-release) supplies the latest stable tag. Discovery is a separate ledger entry: a matching asset is not yet approved or inspected.

```sh
python -m rr discover --project notepad-plus-plus --repo notepad-plus-plus/notepad-plus-plus --asset 'npp.*.Installer.x64.exe'
```

The pattern must match exactly one asset. You can rerun the command as part of your own schedule; it does not install, run, or automatically trust a newly discovered installer.

## Run a disposable Windows lifecycle

The manual **Disposable Windows lifecycle** workflow uses a fresh GitHub-hosted runner with checkout credentials removed. The included Notepad++ recipe verifies two pinned vendor installers and their Authenticode publisher, then measures:

- install the previous version and verify its executable bytes;
- launch that executable and check that it survives three seconds;
- upgrade in place, verify the new executable bytes and version, and launch it;
- uninstall and check that the main executable is gone.

The worker runs no command supplied by a config file. It refuses normal local use. Its hosted-runner check is a guardrail, not a sandbox or an attestation. Use only reviewed fixtures on a truly disposable worker. The smoke test does not verify a visible UI, preferences, reboots, or cleanup beyond the recorded executable check; it doesn't modify endpoint protection.

Download the JSON receipt from the run's artifacts and attach it locally after registering the candidate preflight:

```sh
python -m rr import-receipt notepad-lifecycle.json
```

Review the source run before importing. Imported receipts aren't signed attestations. The ledger rejects a mismatched digest, conflicting copies of a run, and missing or out-of-order phases. Later steps must say `not-run` after an earlier failure.

## Attach browser QA

The dashboard can show a [Focus Trail QA](https://github.com/forsakenhug/focus-trail-qa) summary for a registered artifact. Run that browser test against the actual app build yourself, then attach it:

```sh
python -m rr import-keyboard report.json --project example --version 1.2.3 --sha256 EXPECTED_SHA256
```

This is an operator-selected association, not proof the running browser app came from those installer bytes. The tool stores counts, not the page text or selectors from the source report.

## Verify and extend

```sh
python -m unittest discover -s tests -v
```

Tests cover distinct revisions with the same version, evidence binding, signature policy, failure/no-run separation, rendering and real HTTP filters. To add a product, keep the read-only inspection path and add a reviewed worker recipe with its own checks. This first release does not include a continuously running release watcher, provision a Windows VM, or run user-supplied installers from the dashboard.
