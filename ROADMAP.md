# Roadmap

This covers the work planned through the end of 2027 and what is not planned. Items have no fixed dates. Released items stay here for context; [CHANGELOG.md](CHANGELOG.md) has the details. Issues labelled `good first issue` are the easiest way in.

## 0.4.0 (released)

- SLH-DSA (FIPS 205): the 192 and 256 parameter sets count as an expected signature, and SLH-DSA 128 is blocked as below category 3 (ruleset 4).
- Standards mappings in [`mappings/`](mappings/): NIST IR 8547 and the 2026 Korean PQC pilot migration call, item by item, with the code that does each check.
- A first-contribution section in CONTRIBUTING.md and this roadmap.

## 0.6.0 (released)

The four gaps in the NIS and NSR draft mappings (posted 2026-11-16) that a migration check can close:

- A 112-bit key floor: a classical key whose stated size is below 112-bit security is never allowed (draft guideline S1).
- PQ/PQ hybrid lines are marked in the inventory (draft guideline S2).
- Allowlist entries can record residual risk, compensating control and replacement plan (draft guidebook G9).
- The TLS report adds the cipher suite and the certificate expiry (draft guidebook G7).

## 0.7.0 (released)

- The inventory is also written as a CycloneDX 1.7 CBOM (1.6 before 0.14.0; EU PQC roadmap, section 6.2), validated in CI against the official schema.
- First-run and CI fixes from a new-user review: `pqproof examples`, English reading notes in the evidence, input errors, and CI examples that keep the base tree outside the converted tree.

## 0.8.0

- TLS targets are verified by default (OpenSSF Best Practices silver, `crypto_certificate_verification`): a target without a CA is checked against the system trust store and its host name, and trust on first use needs an explicit `#tofu`. A certificate that does not verify leaves `b-tls` undecided instead of passing.
- The tool checks that the `tls_probe` binary on disk is the version it needs (0.6.0) before a TLS run, and `pqproof doctor` warns about an old one left in the cache or `PROBE_BIN_DIR`.

## 0.9.0

- KCDSA and EC-KCDSA, the Korean discrete-log signatures, are caught by name and OID in the residue count (`G-DH-DSA`, ruleset 9) and by name in the inventory, the Java name classifier and the CBOM export. They were missed before: `G-DH-DSA` counted DSA only as a quoted literal, and the inventory's `dsa` pattern needs a word boundary.

## 0.10.0

- On macOS a TLS target without a CA file is verified by Go's own verifier against Apple's system roots (`tls_probe` 0.7.0, ruleset 10), the same way as on Linux: the operating system no longer fills in a missing intermediate or trusts keychain roots, so the same target gets the same answer on every Mac.

## 0.11.0

- SLH-DSA names are judged by their parameter set when read only from an OID (OpenSSL before 3.5, LibreSSL) and when written with a dot (`slhdsa.SHA2_192s`), ruleset 11. The OID part was an outside contribution (#34, carried in #43).

## 0.12.0

- The console prints in English with `--lang en` or `PQPROOF_LANG=en`: settings, progress, check lines, summary and next steps. Korean stays the default, and the result folder is the same in both languages.

## 0.13.0

- Each TLS target gets a third handshake that offers the profile's hybrid group followed by `X25519,P-256,P-384`. A server that picks a classical group there fails, whatever `CLASSIC` says (item K24 of the KISA draft guide mapping). Four reference servers check the probe before each run (`tls_probe` 0.8.0, ruleset 12).
- `EXPECT=cert` also checks the leaf certificate's signature algorithm. The chain the server sent and the verified chain are recorded and shown, not judged.
- `SYSTEMS=<file>` names information systems by path globs and TLS addresses and shows what is left per system (items K3 and K7 of the KISA draft guide mapping). It changes no verdict.
- Evidence format 5 records the new fields (`systems`, `params.systems`, `tls.targets[].both`, `tls.baseline[].both`); `--verify` reads formats 1 to 5.

## 0.14.0

- Go `crypto/mlkem` names count for `c-expect` (ruleset 13).
- Blockchain wallet libraries (ethers, viem, web3.js, bitcoinjs, Solana, Sui, Stellar, `eth_account`, the Rust and Go wallet crates) give blocking CBOM rows, and Falcon-512 and FN-DSA-512 are below category 3 under every profile (ruleset 14).
- `PROFILE=chain` counts FN-DSA-1024 and the SP 800-208 LMS and XMSS parameter sets as expected signatures.
- A CBOM scan that fails or loses rows leaves `a-cbom` undecided, and man pages, plain-text docs and top-level `regress/` and `test-*` folders are no longer counted as code. Both came from running `pqproof inventory` on three public projects.

## 0.15.0

- The first run starts with `pqproof inventory .`, and a run started inside the tree it checks writes its result folder next to the tree, not into it (the scanners read a folder inside as code).
- The GitHub Action gets `mode: inventory`, a CI entry with no verdict for a team that has not migrated yet.
- Without `--lang` or `PQPROOF_LANG`, the screen follows the locale (English outside a Korean, C or POSIX locale).

## KISA PQC migration guide (draft)

The Ministry of Science and ICT and KISA posted a draft PQC migration guide for the private sector on [2026-12-09](https://www.kisa.or.kr/2060305/form?postSeq=15). `mappings/kisa-pqc-guide.json` maps 25 of its items, each quoting the draft and marked covered, partial or gap. 0.13.0 covers K23 (the certificate checked apart from the key exchange) and K24 (the negotiated method on a combined offer) and helps with K3 and K7, which stay partial; the site shows the table.

Next: the table follows the final version of the guide when it comes out.

## 1.0

From 1.0 a change that can move a verdict needs a new MAJOR version ([CHANGELOG.md](CHANGELOG.md)), so 1.0 waits until the rules stop changing often. At the earliest it is the release that follows the final KISA PQC migration guide, so that the Korean mapping follows a final text. A release cadence and how long older lines get fixes are set at 1.0.

## Next

- KpqC reference KATs: add new versions to `scan/kat-kpqc.json` when a KS standard or a new reference release comes out.
- A PQC-only profile that does not count a hybrid result as finished (NIST IR 8547, section 3.2).
- An agility signal: algorithm names fixed in code against names read from configuration (NIST IR 8547, section 1.1).
- LMS and XMSS (NIST SP 800-208) as expected firmware signatures under the cnsa2 profile (CNSA 2.0 FAQ). The chain profile counts their parameter-set names from ruleset 14.
- More mappings as public documents come out.
- FIPS 206 (FN-DSA) and FIPS 207 (HQC) in the default profiles once NIST publishes them. FN-DSA-1024 names count under the chain profile from ruleset 14.

## Under review

Ideas for new checks. None has a release or a date, and some may never become a check.

- Composite certificates (a classical and a post-quantum signature in one certificate).
- How long an old certificate may stay valid next to its replacement.
- Size and transfer limits: larger post-quantum keys and signatures against message and handshake size limits.
- Time limits: handshake time against TLS targets.
- A run on the previous release's tree after a rollback.

## Not planned

- Claims that a product meets a standard. A verdict says what PQ-Proof found in two trees.
- Running the code under test. PQ-Proof reads source and answers; it does not build or execute them (DESIGN.md).
