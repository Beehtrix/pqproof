# Security policy

## Supported versions

While PQ-Proof is 0.x, only the newest 0.N line gets fixes ([GOVERNANCE.md](GOVERNANCE.md#releases)). A security fix that moves no verdict comes out as a PATCH of that line while `main` holds no changes for the next MINOR. Otherwise, and when the fix moves a verdict, it comes out in the next MINOR as soon as it is ready. A release that can change verdicts says so under "Verdict impact" in [CHANGELOG.md](CHANGELOG.md).

## Reporting a vulnerability

Please report privately through GitHub: open [Report a vulnerability](https://github.com/g1mn/pqproof/security/advisories/new) on this repository (Security tab, then "Report a vulnerability"). Do not open a public issue for it. The lead maintainer handles reports ([GOVERNANCE.md](GOVERNANCE.md)). I aim to answer within a week.

Helpful things to include: the PQ-Proof version (`pqproof --version`), the two trees or a small tree that shows the problem, the command and environment variables you used, and the evidence folder the run wrote.

## After a report

1. The report is acknowledged within 7 days.
2. The problem is reproduced and its severity assessed (CVSS).
3. A fix ships as a PATCH of the newest 0.N line or in the next MINOR (see Supported versions). A GitHub security advisory is published, and a CVE is requested when one applies.
4. The fix is listed under "Security" in [CHANGELOG.md](CHANGELOG.md).
5. The reporter is credited by name in the advisory and the changelog, unless they ask to stay anonymous.
6. The disclosure date is agreed with the reporter. By default it is no later than 90 days after the report.

The threat model, trust boundaries and the weaknesses the code counters are in [ASSURANCE.md](ASSURANCE.md).

## What counts

PQ-Proof judges a migration and writes evidence that others may rely on. These are security problems for this project:

- a tree that still uses classical public-key code in a way the documented rules cover, and gets a pass;
- a weakened TLS setting covered by the `b-weakening` rules that is not caught;
- an evidence folder that someone changed and that `--verify` still accepts, apart from the documented limit that anyone can rewrite every file and hash at once;
- an input tree or zip that makes PQ-Proof run code from it, write outside the output folder, or read files outside the inputs;
- a SARIF file or GitHub Action output that reports pass when the run did not pass;
- with `pqproof impl judge`, answers or a `.rsp` that match no accepted reference version (or accept a changed signature) and still get an `i-kpqc` pass, or an answer file, `.rsp` or copied evidence that makes PQ-Proof run code or that `--verify` accepts after a change;
- with `pqproof impl judge --pq-verify`, an argument string that gets a refused pq-verify option through (network vectors, output paths, harness commands) or makes PQ-Proof start it through a shell, or a pq-verify report that gives `i-nist` a pass when the audit did not pass.

pq-verify is a separate program that loads and runs the library it audits, and it is not a sandbox. Apart from the audit you ask for with `--pq-verify`, PQ-Proof runs it only as `pq-verify --version` (in `pqproof doctor` and before the audit), which loads no library. What an audited library does when pq-verify loads it is outside PQ-Proof; audit untrusted libraries in a container or VM. The example harness `examples/impl/kpqc_harness.py` loads and runs the libraries you give it in the same way. A match in `pqproof impl` is a match with a pinned reference KAT, not a certification ([guide/impl.md](guide/impl.md#limits)).

Known limits listed in [DESIGN.md](DESIGN.md#limits), for example policy values in JSON or YAML and TLS settings outside the given tree, are not vulnerabilities by themselves. A report that shows one of them hiding a real classical key in practice is still welcome.
