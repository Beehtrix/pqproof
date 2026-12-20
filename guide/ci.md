# CI

PQ-Proof fits a pipeline as one step: judge the change against its base commit, keep the evidence folder, and show the remaining classical lines where reviewers look. Exit codes: 0 pass, 1 fail, 2 usage or input error, 3 undecided, 4 tool error, and 5 for a pass that needs review under `FAIL_ON_REVIEW=1`.

| Scenario | Command | Example |
|---|---|---|
| A migration pull request | `pqproof <base tree> <pull request tree>`, or the Action with `original` and `converted` | `examples/github-actions/pqproof-sarif.yml` |
| After the migration: stop classical code from coming back, catch expired allowlist entries | `pqproof check .`, or the Action with `mode: check` | `examples/github-actions/pqproof-check.yml` |
| A first survey or an audit, no verdict | `pqproof inventory <tree>` writes `inventory.json`, `tables/cbom.csv` and `tables/cbom.cdx.json` (CycloneDX 1.7), or the Action with `mode: inventory` | |

`check` judges one tree with the same rules. The checks that compare two trees (`a-input`'s common files, `b-weakening`, `r-review`) are "not applicable" and never count as passed; `receipt.json` records `params.mode: check`. So check mode does not catch TLS weakening (a trust-all `TrustManager`, `InsecureSkipVerify`, a lower minimum version) or a removed verification call: run the two-tree judgment on every pull request and use `check` on `main` as an extra guard for classical algorithms, allowlist expiry and review age. `a-input` still reports counted folders, oversize files and links; a code link outside the tree leaves it undecided, and fails it under `REQUIRE_REVIEW=1`. Before 0.2.0 the only way was to pass the same tree twice, which ended undecided because the original showed nothing to migrate.

## Keep the base tree outside the converted tree

The converted tree is usually the checkout (`.`), and everything inside it is judged as part of it. Before 0.7.0 the GitLab and Jenkins examples unpacked the base commit into `original/` and wrote the evidence folder (and, for Jenkins, a virtual environment) inside the checkout, so a finished migration failed on its own copies. Write the base tree, the evidence folder, the SARIF file and any tool environment to a temporary folder (`$RUNNER_TEMP`, `mktemp -d`, Jenkins `WORKSPACE_TMP`) and copy the report into the workspace only after the run. The examples do this.

Build the base tree with `git read-tree` and `git checkout-index` into a temporary index, not with `git archive`: `git archive` leaves out paths marked `export-ignore` in `.gitattributes`, and those unchanged files then look added in the converted tree (a weakening there fails `b-weakening`).

```bash
T=$(mktemp -d)
GIT_INDEX_FILE="$T/base.idx" git read-tree "$BASE"
GIT_INDEX_FILE="$T/base.idx" git checkout-index -a --prefix="$T/original/"
OUT="$T/evidence" pqproof "$T/original" .
```

## GitHub Action

`action.yml` is a composite Action.

- Inputs: `original` (not used with `mode: check` or `mode: inventory`), `converted`, `mode` (`pair`, `check` or `inventory`), `profile`, `allow-list`, `require-review`, `expect`, `scope`, `classic`, `exclude`, `tls-targets`, `probe-bin-dir`, `output-dir`, `sarif-file`, `sarif-anchor`, `fail-on` (`not-pass`, `review`, `fail` or `never`; `review` also stops a pass that has a check needing review) and `python`.
- Outputs: `verdict` (`pass`, `fail`, `undecided`, or `error` when no evidence was written; `inventory` in inventory mode, below), `evidence-hash`, `exit-code`, `output-dir`, `sarif-file` and `review-checks` (the ids of the checks that need review).

Inputs reach the scripts only through environment variables. The Action runs `--verify` on the evidence it wrote and reports `error` if that fails. Its job summary lists the checks and the ones not counted as passed.

`mode: inventory` is the way in for a team that has not migrated yet, where `pair` and `check` would only show a failed job. It runs `pqproof inventory` on `converted` and gives no verdict, so classical keys never fail the job:

```yaml
- uses: g1mn/pqproof@<commit SHA>
  id: pqproof
  with: { mode: inventory, converted: . }
```

The job summary shows the CBOM locations, the blocking locations and the public-key code lines per family, and `output-dir` holds `inventory.json` and the CBOM tables (under `runner.temp` by default, so upload it with `actions/upload-artifact` to keep it). `verdict` is `inventory` when every scan finished. A scan that did not finish (exit 3) gives `undecided`, and a usage or tool error gives `error`, so a partial count never reads as a complete inventory; `fail-on` handles them as in the other modes. `original` is ignored, as in check mode, and of the other inputs only `scope`, `output-dir` and `python` change the result (`profile`, `expect`, `classic` and `tls-targets` are still checked for valid values, `fail-on` is checked too, and `profile` is recorded in `inventory.json`). There is no SARIF file: `sarif-file` stays empty, so an upload step with `if: steps.pqproof.outputs.sarif-file != ''` is skipped.

`examples/github-actions/pqproof-sarif.yml` judges a pull request against its base commit and uploads the SARIF file to code scanning:

- It reads the allowlist from the base commit and warns when the pull request changes it. An author cannot add entries and fill in their review fields in the same pull request; the new entries apply after they are merged.
- `CODEOWNERS.example` puts `notes/unconverted.json` behind a security owner's approval.
- The Action is pinned to a commit SHA, not a tag, because a tag can move. Release assets carry build provenance: `gh attestation verify <file> --repo g1mn/pqproof`.
- From 0.7.0 the SARIF file goes to `$RUNNER_TEMP/pqproof.sarif` unless `sarif-file` names another path, so a second run in the same workspace does not scan it, and a `sarif-anchor` that is not in the converted tree gives a warning instead of an alert on a missing file.

## Pinning

The Action does not install from PyPI: it runs `prove.sh` and `src/pqproof/sarif.py` from its own checkout, so its version is the commit SHA on the `uses:` line, and the runner needs only bash, Python 3.9 or later and OpenSSL. The CLI path (GitLab, Jenkins, `pqproof-check.yml`) installs the wheel, which has no dependencies, so one hash pins it:

```bash
pip download --no-deps --only-binary=:all: pqproof==X.Y.Z -d wheel && pip hash wheel/*.whl   # once, into pqproof.txt
pip install --no-deps --only-binary=:all: --require-hashes -r pqproof.txt
```

When you move to a new release, change the Action SHA and the pip pin together.

## SARIF

`pqproof sarif <output folder> [-o file] [--uri-prefix path/] [--anchor file] [--lang en|ko] [--include-notes]` turns the evidence into SARIF 2.1.0. It first recomputes `receipt_id` and the hash of every file it reads; on a mismatch it writes nothing and exits 2. `--lang` sets the language of the rule descriptions (`en`, the default, or `ko`). `--include-notes` also writes note-level results for the checks that passed.

| Rule | Source | Level |
|---|---|---|
| `a-cbom` | blocking rows of `tables/cbom-fixed.csv`, one result per location, and rows left for review (a write path inside an allowed range) | error; review rows warning |
| `c-classic` | `LEFT` lines of the nine public-key families, weak PQC, legacy writes and site rules in `artifacts/residue-fixed.txt`, minus allowed and hybrid lines | error; listed review lines warning |
| `b-weakening` | `weakening.deny` | error, at file level |
| `r-review` | `weakening.review` | warning, at file level |
| `r-allow` | allowlist entries in effect without review, unused entries, write paths | warning; error under `REQUIRE_REVIEW=1` |
| `c-expect`, `b-tls`, `a-input` | the check status | error on fail, warning on review or undecided, attached to the `--anchor` file or kept as a run notification |

Checks that ended not applicable or undecided are listed in `run.properties.notCountedAsPass`. Fingerprints hash the rule, path, algorithm and snippet without the line number, so an alert survives a line shift. Snippets are masked for secrets before they are written and hashed, and `run.properties.redactedSnippets` counts the masked values.

## GitLab, Jenkins, SonarQube

- GitLab: `examples/gitlab/pqproof.gitlab-ci.yml` runs on merge requests, converts the SARIF file into a Code Quality report with `examples/gitlab/sarif_to_codequality.py` (shipped in the wheel), and keeps the evidence folder.
- Jenkins: `examples/jenkins/Jenkinsfile` records the SARIF file with the Warnings Next Generation plugin and archives the evidence folder.
- SonarQube: set `sonar.sarifReportPaths=pqproof.sarif` to import the results as external issues.

All of them read the allowlist from the base commit.

## Implementation check

Run `pqproof impl judge` with `FAIL_ON_REVIEW=1`. A KpqC implementation that matches only an old reference version (SMAUG-T 1.1.1, HAETAE 1.1.2) or a known variant is "needs review", which leaves the verdict at pass, so without it the step exits 0 and prints `VERDICT=PASS (needs review: i-kpqc)`. With it the step exits 5. Keep the `impl-out-*` folder as an artifact; see [guide/impl.md](impl.md).

```bash
FAIL_ON_REVIEW=1 pqproof impl judge answers.json
```

## Offline runners

A runner without internet needs the wheel (from an internal package mirror, or `pip download pqproof` elsewhere), bash, OpenSSL and, for TLS targets, the `tls_probe` binary for its platform with `SHA256SUMS` from the release. PQ-Proof itself connects only to the servers in `TLS_TARGETS` and `TLS_TARGETS_ORIG` (and, before measuring them, its own four reference servers on 127.0.0.1; two before 0.13.0). From 0.10.0 `tls_probe` verifies with Go's own verifier on macOS too (Apple's system roots, no chain completion and no connection to addresses in the certificate), so it reaches only the targets; give the CA file (`#/abs/path/ca.pem`) for a private CA or a server that leaves out its intermediate.
