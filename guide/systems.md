# Systems

A migration plan is kept per information system: which systems still use classical public-key cryptography, which places stay on purpose, and when each system moves. PQ-Proof judges files and TLS addresses. A systems file tells it which files and addresses belong to which system, so the evidence can count what is left per system. The verdict does not change.

## Write one

```json
{"systems": [
  {"name": "payments-api",
   "paths": ["services/payments/**", "libs/crypto/**"],
   "tls": ["127.0.0.1:8443"],
   "owner": "payments team",
   "plan": "ML-KEM key exchange by 2027-06, partner webhook after the partner moves"},
  {"name": "build tools", "paths": ["tools/**", "*.toml"]}
]}
```

Pass it with `SYSTEMS=path`. It works for two trees, `check` and `inventory` (which probes no TLS).

- `name`: required, unique, up to 100 characters. A name that starts with `=`, `+`, `-` or `@`, or holds `;` or `=`, is an error: the name goes into CSV cells that spreadsheets read as formulas and into the `k=v; k=v` context of the CycloneDX files.
- `paths` (optional): globs relative to the scanned tree, matched the same way as `EXCLUDE`: `**` and `*` match across folders, a pattern without `/` also matches a file name anywhere, and a plain folder name matches everything under it. A path that starts with `/`, has a `..` part, has an empty or `.` part (`a//b`, `./.`, `.`) after normalising, has a bracket range whose start is after its end (`[z-a]`, read differently by different Python versions) or does not read as a glob is an error.
- `tls` (optional): `host:port` addresses, compared with the address part of each `TLS_TARGETS` entry (before `@` and `#`), ignoring case.
- `owner`, `plan` (optional): free text up to 500 characters, copied to the evidence. The tool does not read them.
- Any other field, a duplicate key, two names that are the same after Unicode NFC normalising, the same `tls` address in two systems, a control character or a lone surrogate in a text field, a file over 1 MiB, more than 1000 systems, more than 200 `paths` or 200 `tls` in one system, or more than 5000 of both in the file is a usage error (exit 2), as is a file that cannot be read.

A location belongs to the first system in the file whose glob matches it. For a keystore row (`keys/server.p12#alias`) and a file holding several SSH keys (`path#2`) the glob is matched against the file path before `#`. `scan.py` writes characters outside `A-Z a-z 0-9 . _ / -` as `?` (`legacy app/` becomes `legacy?app/`), so for a location with `?` the glob is also tried with those characters written as a literal `?` (one `?` character, not any character). The glob's `*`, `?` and `[...]` groups stay as written, and a glob without `/` keeps its folder rule (`legacy app` also matches `legacy?app/X.java`). A location no system matches is shown as `(미지정)` (unassigned), and that row appears in the table only when something is unassigned. A glob that matches no file in either tree, and a `tls` address that is not in `TLS_TARGETS`, get a warning on the screen and are listed in `systems.unmatched` and under the per-system table, so a system with zero locations left because nothing matched is told apart from one that has none; the verdict does not change. An address in `TLS_TARGETS` that has no result because the probe stopped before measuring (a wrong probe version, a container that could not start) shows as not measured, not as not probed.

## Where it shows

- `tables/cbom-orig.csv`, `tables/cbom-fixed.csv` (and `tables/cbom.csv` for `inventory`): a `시스템` (system) column.
- The CycloneDX files: `system=` in each occurrence's `additionalContext`, and a `pqproof:system` property on each component for every system it appears in.
- The allowlist table in `receipt.html`: the systems each entry covers.
- The TLS table in `receipt.html` and `tables/tls.csv`: the system of each target (the last column of `tables/tls.csv`).
- `receipt.html`, `tables/report.md` and the screen: one row per system with the classical public-key locations left in the fixed tree, the locations kept by the allowlist, each TLS target's result and the plan. A TLS result is pass or fail; not measured when the target's certificate did not verify, when the OpenSSL cross-check disagrees with the probe for that target, or for every target when `b-tls` is undecided (a probe error, a failed control or a cross-check disagreement); and not probed (`재지 않음(TLS_TARGETS에 없음)`) for an address in the file that is not in `TLS_TARGETS`.
- `receipt.json`: `params.systems` (the path you gave) and `systems` (the parsed file, the table, the system of each TLS target and allowlist entry). `inventory.json` gets the same block with the TLS cells, `targets` and `allow_entries` empty, and `pqproof inventory` prints the per-system lines and warnings on the screen too.

The file is copied to `artifacts/systems.json` and its SHA-256 recorded. `pqproof --verify` reads the copy, assigns every row of both CBOM tables and every TLS target again and rebuilds the table, checks the row count and the total of locations left against `cbom.fixed`, that each table has one `시스템` column at the end, that `tables/tls.csv` has three rows for each TLS target, that the occurrences of each CycloneDX file sit at the same locations as the rows of its CBOM table, and that the `system=` of every CycloneDX occurrence and the `pqproof:system` properties of every component match the definitions, so an edited table or copy fails the check. A receipt that keeps `params.systems`, the copy, a `시스템` column, a `pqproof:system` property anywhere in a CycloneDX file, or an occurrence whose `additionalContext` ends with a `system=` part that the note of that location in the CBOM table does not explain (a file that is not JSON counts too) but drops the `systems` field fails too. A source line whose excerpt holds `; system=` is not a trace, and when an older evidence's CBOM table cannot be read (a cell over the csv field limit) only the properties count. With or without `SYSTEMS`, a format 5 `tables/tls.csv` must be in the artifact list and have one row per handshake of `tls.targets`, in order, with the target, the namespace, the result cells, the trust mode and the pass cell copied from the receipt. It checks the evidence against itself; it does not judge the trees again. Without `SYSTEMS` none of this appears and the folder is the same as before.

## Limits

- The link between paths, addresses and systems comes from the file a person writes. The tool does not discover it and cannot tell a wrong assignment.
- A system with no code in the scanned tree and no TLS address shows zero locations left. That is not a measurement; only the plan is real there.
- Locations are counted, not lines: two findings on one line count once.
- `--verify` checks the evidence against itself. Without a signature it cannot stop a forgery that rewrites every output file and hash.
- `--verify` checks that the globs listed as unmatched are globs of the copied file, in its order and once each, and that none matches a CBOM location. Without the tree's file list it cannot prove a listed glob matched no file at all, and it cannot notice an unmatched glob deleted from the list.
- `--verify` gives up, as a failed check, when the globs times (3 x the CBOM rows of both tables + the fixed-tree rows + the allowlist targets) passes 50 million. A run that would pass that limit leaves out everything `SYSTEMS` adds (the system columns, the CycloneDX properties, the copy, `params.systems`, the table), so its own check still passes; the verdict is the same. Only the screen warns about it: the evidence does not record that `SYSTEMS` was given.
- The `제시 그룹` (offered groups) and `기대` (expected) cells of `tables/tls.csv` are not checked against the receipt: they come from the tool's constants, and a later version that changes them would fail evidence written by this one.
- Two folders whose names differ only in characters `scan.py` writes as `?` (`결제/` and `배송/` both become `??/`) cannot be told apart in its rows: a glob for one also matches the other's masked rows.
- A folder or file name with `[` or `]` (`odd[1]/`) is written by `scan.py` with those characters as `?`, and the glob keeps `[...]` as a group, so its `scan.py` rows show `(미지정)` while the `cbom-scan` rows of the same file get the system.
- A bracket group with characters outside `A-Z a-z 0-9 . _ / -` (`[가-힣]`) is kept as written, so it does not match the `?` that `scan.py` writes for those characters: such a glob matches the `cbom-scan` rows only.
- CycloneDX keeps a location as a path and a line number, so `x:01` and `x:1` (and an empty location and a file named `unknown`) give the same occurrence. `--verify` resolves the system once per such pair and fails evidence where one pair stands for rows in different systems; when it looks for a `system=` trace without the `systems` field, the notes of all rows of one pair explain each other.
- `--verify` reads the system as the last `system=` of each CycloneDX `additionalContext`. A forgery that moves a `system=` part to the end and rewrites every output file and hash is the full rewrite above.
