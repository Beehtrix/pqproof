# Outputs

Each run writes a new folder: `OUT=...`, or `./proof-out-YYYYMMDD-HHMMSS` (with `-2`, `-3` when two runs start in the same second; under `<W>/evidence` when the original is `<W>/orig`). A folder given in `OUT` that already exists stops the run.

The folder never goes inside a tree being checked: the scanners walk the tree on disk while the run writes, so they would read it as code. When the working folder is inside a checked tree (`pqproof inventory .`, `pqproof check .`), the default folder goes next to the tree, in the parent of the outermost checked tree that holds the working folder; the same holds for `<W>/evidence` when `<W>` itself is a checked tree, and the folder is then named `proof-out-YYYYMMDD-HHMMSS`. If that parent cannot be written (a container, say), the run stops with exit 2: set `OUT`. An `OUT` inside a checked tree stops the run (exit 2). Folders inside a tree that carry a default result name (`proof-out-…`, `inventory-out-…`, `impl-out-…`, or `proof-…`, `inventory-…`, `impl-…` under an `evidence` folder) with a `receipt.json` or `inventory.json` are still read as code, since skipping a folder by its name would let anyone hide code under that name. The run names them; move them out only if PQ-Proof wrote them.

## Open first

| File | For |
|---|---|
| `receipt.html` | people: the whole evidence on one self-contained page, dark and light theme |
| `receipt.json` | programs: the verification evidence ([schema](../schemas/receipt-v5.schema.json), format 5 from 0.13.0) |
| `tables/report.md` | a document: the check table, the blocking locations after a failure, and what is left after the migration |
| `README.txt` | the folder itself: the verdict, what to open first, the re-check command and what to look at before sharing (from 0.2.0) |

## Everything else

- `deck.json`: a short summary for slides or a dashboard. `evidence-fragment.json`: the main numbers in a flat form for another record.
- `tables/cbom-orig.csv`, `tables/cbom-fixed.csv`: the CBOM of both trees, one row per location, with its verdict and reason. `tables/fragment.html`: the report as an HTML fragment.
- `tables/cbom-orig.cdx.json`, `tables/cbom-fixed.cdx.json` (from 0.7.0; `tables/cbom.cdx.json` for `pqproof inventory`): the same rows as a CycloneDX 1.7 CBOM (1.6 before 0.14.0), for tools that read that format. One component per algorithm, one occurrence per CSV row; the status, threat and reason of each row are copied into `additionalContext` and `pqproof:*` properties, and the verdict of record stays in `receipt.json` and the CSV. The file has no timestamp and its `serialNumber` comes from its content, so the same trees give the same bytes.
- `tables/summary.csv` (the checks), `tables/java.csv` and `tables/java-usage.csv` (classical lines per rule and per location), `tables/tls.csv` (TLS results).
- `artifacts/`: raw scanner output, the copies of `residue.sh`, `scan/test-paths.ere` and `scan/skip-dirs` (`artifacts/skip-dirs`) that ran, TLS probe transcripts, the weakening result, the list of changed files, a copy of the allowlist and, with `SYSTEMS`, a copy of the systems file (`artifacts/systems.json`, [systems.md](systems.md)). `artifacts/cbom-orig/` and `artifacts/cbom-fixed/` hold the CBOM scanner's own output for each tree: `cbom-<date>-<time>.csv`, `cbom-<date>-<time>.md` and its log `run.log`.
- `in/`: zip inputs, unpacked.
- An implementation check (`pqproof impl judge`, folder `impl-out-YYYYMMDD-HHMMSS`) writes the same `receipt.*`, `deck.json`, `README.txt`, `tables/report.md` and `tables/summary.csv`, plus `tables/impl.csv` (one row per parameter set and version) and `artifacts/impl/` (the answer, the answer key, the question sheet, and the pq-verify report and run record when `--pq-verify` ran). See [impl.md](impl.md).

Re-check with `pqproof --verify <folder>`. It fails on any file that is not listed, and on a changed `README.txt`, so keep notes outside the folder.

The screen output is in English with `--lang en` or `PQPROOF_LANG=en` (from 0.12.0) and in Korean with `ko`. Without either it follows the locale (from 0.15.0; Korean before): Korean for a `ko` locale, `C`, `C.UTF-8`, `POSIX` or none, English for any other ([quick start](quickstart.md)). The language changes only the screen: the folder, `receipt_id` included, is byte-identical, and the check text in `receipt.json` (`actual`) stays Korean. A screen line is printed in Korean as a whole when the English table does not know one of its phrases yet, or when a path or other value you gave is spelled like a tool phrase at that place in the line (a file named `TLS 서버·클라이언트 신호 0`, for example). One case is not caught: a value spelled exactly like a tool phrase the table does not know yet stays in an English line as if it were your value.

## Re-judge under another profile

`tools/rejudge.py` runs the trees of a past evidence folder again under another algorithm profile, after checking that the trees have not changed:

```bash
python3 -I tools/rejudge.py <evidence folder>... --profile cnsa2 [--out <folder>]
```

Each folder prints one line: old profile and verdict, new profile and verdict, and the new evidence folder. When the new verdict is `pass` but something still needs a person, the line puts the same note beside it that `prove.py` prints (`2 allowed entries not yet reviewed by a person`, for example). When the old and new ruleset numbers differ, the line also prints both (for example `[ruleset 14 → 15]`). The replay uses the current rules, the current test path list and today's date for allowlist expiry, so a verdict can change for a reason other than the profile. The old evidence folder and the rule files are not touched.

Each folder is checked with `pqproof --verify` first. That shows the folder is consistent with itself; it does not prove who made it, since someone who edits a receipt can also recompute its hashes. The trees named by the receipt are hashed with the skip rules the run used (the `artifacts/skip-dirs` copy in the evidence) before and after the run; a tree that is missing, changed or changes during the run is skipped with the reason, and a zip's SHA-256 is checked again after the run too. A folder input is read after its hash check. A zip input needs the original zip, checked against its recorded SHA-256, because the unpacked copy under `in/` leaves out the links in the zip. The allowlist is restored from its copy in the evidence (`artifacts/allow-list.json`); settings that were off stay off. A folder is skipped, with the reason on its line, when it used a custom `RESIDUE` script (or a `java.residue_kind` of `custom`), `TLS_TARGETS`, `SYSTEMS` or a `RECON` file. For format 1 and 2 inputs, the file list from the old hash walk is compared with the current skip rules: the original tree is replayed when the lists are the same, and the folder is skipped with the reason when they differ. The output folder is claimed, so a failed replay removes only folders it created. Without `--out`, the new folder is placed outside the input trees and every evidence folder in the batch, even when the command starts inside one of them. Each folder uses a new cache, so its CBOM outputs do not reuse absolute paths from an earlier folder in the same run.

Exit codes: `0` when every folder was judged (a new verdict of `fail` still exits `0`); `1` when one or more folders were skipped; `2` for wrong arguments (an unknown `--profile`, for example), or when `--out` would be inside the old evidence folder or one of its input trees; in the `--out` case nothing is written and the batch stops before replay. A folder that is skipped does not stop the others.

## Before you share it

- Absolute paths on your machine: the input folders, the tools and the output folder in `receipt.json` and `receipt.html`, and the scanned folder and command line at the top of each CBOM report.
- For a zip input, `in/` holds the whole unpacked source.
- Excerpts of source lines replace values that look like secrets with `***`: after `-storepass`, `-keypass`, `pass:`, an `ssh-keygen -N` passphrase, `password=`, `token=`, `secret_key=` and similar names, after `Bearer`, and strings with known token prefixes (AWS, GitHub, GitLab, Slack and others). From 0.5.0 that covers every excerpt in the folder: `tables/`, `tables/report.md`, SARIF snippets and the scanner output under `artifacts/` (CBOM reports and `residue-*.txt`). Before 0.5.0, `artifacts/residue-*.txt` quoted lines as they were and the CBOM reports missed some of these values. The console says how many. Other text on the line stays, so read the excerpts before you share the folder.

## Evidence hash

`receipt_id` is the SHA-256 of `receipt.json` without that field, in RFC 8785 canonical form. Each run gets its own value, because the evidence records when and where it ran; the verdict and the checks come out the same for the same inputs. A hash shows that the files are the ones the evidence describes, not who made them: compare `receipt_id` with a value from a place you trust, such as the console output of the run. [DESIGN.md](../DESIGN.md#verification-evidence-and-the-evidence-hash) has the exact rules.

## Machine-readable contract

`schemas/receipt-v5.schema.json` (JSON Schema draft 2020-12) describes evidence format 5 (0.13.0 and later; it adds the optional `systems` field and `params.systems`, written only with `SYSTEMS`, and the third TLS handshake `tls.targets[].both` and `tls.baseline[].both`), `schemas/receipt-v4.schema.json` format 4 (0.3.0 to 0.12.0; two-tree and one-tree receipts keep the fields of format 3, and an implementation check adds `params.mode` `impl` and the `impl` field), `schemas/receipt-v3.schema.json` format 3 (0.2.x), `schemas/receipt-v2.schema.json` format 2 (0.1.x), and `schemas/unconverted.schema.json` the allowlist. Within one `format_version` these fields keep their name, type and meaning:

- `format_version`, `tool_version`, `ruleset_version`, `ruleset_sha256`, `receipt_id`, `verdict`
- `checks[].id`, `checks[].status` (the values the schema lists; only `pass` counts as passed)
- `inputs.*.tree_sha256`, `inputs.*.zip_sha256`, `artifacts[].path`, `artifacts[].sha256`
- the counts under `cbom`, `java` and `allowlist`
- the exit codes (0 pass, 1 fail, 2 usage or input error, 3 undecided, 4 tool error, 5 pass that needs review under `FAIL_ON_REVIEW=1`) and the Action outputs (`verdict`, `evidence-hash`, `exit-code`, `output-dir`, `sarif-file`, `review-checks`)

Text meant for people (`checks[].title`, `expected`, `actual`, `note`, warnings, the Korean words in tables) can change in any release. Do not parse it. `format` is the fixed string `pqc-proof receipt 1` from the first public copy; read `format_version`. The schema is closed, so adding, removing or renaming a field, or changing its type or meaning, raises `format_version`, and `--verify` keeps reading the older formats. A released schema file never changes. An older pqproof does not read a newer format: 0.12.0 stops on a format 5 receipt and says which formats it reads.
