# Quick start

PQ-Proof lists the classical public-key crypto left in your code, judges one tree, and judges two trees (the code before a post-quantum migration and after it) with an evidence folder. This page takes about five minutes.

## Install

```bash
pip install pqproof
pqproof doctor        # the external programs it found and what is missing
```

Judging needs Python 3.9 or later (standard library only), bash 3.2 or later and OpenSSL. With OpenSSL below 3.5 or LibreSSL the run still works; only the TLS cross-check is recorded as not possible. `keytool` (any JDK) is optional and reads `.jks` and `.p12` keystores. Go 1.27 or later is only needed to build the TLS probe (`pqproof build-probe`).

| System | Judge two trees | `--verify`, `sarif` |
|---|---|---|
| Linux, macOS | yes | yes |
| Windows | inside WSL (`wsl --install`, then `pip install pqproof` in Ubuntu) | yes, with Python alone |

## Start with your own code

```bash
cd your-repository
pqproof inventory .        # no verdict: classical public-key lines per family and a CBOM
uvx pqproof inventory .    # the same without installing, if you have uv
```

The console prints one summary: CBOM locations, blocking locations, public-key lines per family (`G-RSA`, `G-EC` and so on) and PQC name lines. The folder `inventory-out-YYYYMMDD-HHMMSS` lands next to the tree you checked (here the repository), not in it, and holds `inventory.json`, `tables/cbom.csv` and `tables/cbom.cdx.json` (CycloneDX 1.7). Your code is not sent anywhere or run. `pqproof check .` judges the tree as it is now, and the next sections judge a before and after pair.

## Run the bundled example

The wheel carries the example trees. `examples/classic` is a small Java, Python and Go "sealer" that wraps a data key with RSA-OAEP and signs with ECDSA P-256; the Go file only wraps the key, with X25519, and signs nothing. `examples/pqc` is the same code moved to ML-KEM-768 (with AES-256-GCM) and ML-DSA-65; the Go file again only wraps the key, now with ML-KEM-768.

```bash
ex=$(pqproof examples)                 # the bundled example folder (from 0.7.0; `pqproof doctor` prints it too)
pqproof "$ex/classic" "$ex/pqc"        # pass, exit 0
pqproof "$ex/classic" "$ex/classic"    # nothing migrated: fail, exit 1
```

From a clone, `bash prove.sh examples/classic examples/pqc` runs the same files.

While it runs, stderr shows the applied settings and one line per step. The console then prints one line per check and the verdict, here in Korean:

```
[a-input] 통과  공통 파일 7/7 · 원본 막는 위치 22 · 원본 공개키 code 28 · TLS 실측 대상 0
[a-cbom] 통과  막는 위치 0곳(원본 22) · 허용 0 · 주석·테스트 0 · 확인 0
[b-weakening] 통과  deny 0 · 본 파일 6
[b-tls] 해당 없음  TLS 서버·클라이언트 신호 0
[c-classic] 통과  공개키 code 0(원본 28) · 보안레벨 3 미만 0 · 레거시 쓰기 0
[c-expect] 통과  E-MLKEM768 6 + E-MLKEM1024 0 = 6 · E-MLDSA65 2 + E-MLDSA87 0 + E-SLHDSA 0 = 2
[r-review] 통과  0건
[r-allow] 해당 없음  허용 목록 없음
VERDICT=PASS  receipt_id=cf9e14079051…
```

From 0.12.0, `--lang en` or `PQPROOF_LANG=en` prints the settings, progress, check, summary and next-step lines in English, and `--lang ko` or `PQPROOF_LANG=ko` in Korean, with the same result folder. Without either, from 0.15.0, the locale picks (before 0.15.0 it was Korean): the first of `LC_ALL`, `LC_MESSAGES` and `LANG` that is set. A `ko` locale, `C`, `C.UTF-8`, `POSIX` or no locale gives Korean (the tool was built for a Korean contest, and GitHub's Ubuntu runners and most containers run with `C.UTF-8`); any other locale, such as `en_US.UTF-8`, gives English. The verdict line, `--verify` and SARIF (`--lang en`) are in English either way. 통과 is pass, 실패 fail, 해당 없음 not applicable, 검토 필요 needs review, 미판정 undecided. What each check means: a-input (the two trees are the same service before and after), a-cbom (no blocking classical location left in the converted tree's CBOM), b-weakening (no TLS setting weakened by the change), b-tls (a live server negotiates the hybrid group, only with `TLS_TARGETS`), c-classic (no classical public-key code left without a reason), c-expect (the expected ML-KEM and ML-DSA use is there), r-review (no verification call removed), r-allow (allowlist entries reviewed by a person). Only pass counts as passed: a check that could not run stays visible as not applicable or undecided.

## Look at the result

The output folder is `proof-out-YYYYMMDD-HHMMSS` (set another with `OUT=`). It is never written inside a tree being checked: when you run from inside a checked tree it lands next to that tree, and here, with the bundled trees, it lands in the folder you run from. Open these first:

- `receipt.html`: the whole evidence on one page, for people.
- `receipt.json`: the same for programs (schema in `schemas/receipt-v5.schema.json`).
- `tables/report.md`: the check table, ready to paste into a document.
- `README.txt`: what is in the folder and how to re-check it.

[outputs.md](outputs.md) describes every file.

## When it fails

The console ends with "다음 할 일" (what to do next, "next steps:" with `--lang en`): the full list of blocking locations in `tables/cbom-fixed.csv` (its columns are in Korean; with `--lang en` the console points to the same rows in `tables/cbom-fixed.cdx.json`, the occurrences with status=block), the classical lines left in `artifacts/residue-fixed.txt`, any weakened TLS setting in `artifacts/weakening.json`, and the allowlist example. Fix the code, or record a line that must stay in an allowlist ([allowlist.md](allowlist.md)). Undecided usually means a TLS server with no address to measure ([configuration.md](configuration.md#tls-targets)).

## Re-check the evidence

```bash
pqproof --verify proof-out-20261119-101500
```

It recomputes the evidence hash (`receipt_id`) and every file hash and rebuilds the page. It needs only Python. Do not add files to the folder; an unlisted file fails the check.

Exit codes: 0 pass, 1 fail, 2 usage or input error, 3 undecided, 4 tool error, and 5 for a pass that needs review under `FAIL_ON_REVIEW=1`. `--verify` gives 0 or 1, 2 when the folder or its `receipt.json` is missing, and 4 on a tool error.

To look at one tree without an original, `pqproof check <tree>` judges it as it is now and `pqproof inventory <tree>` lists what it finds with no verdict ([ci.md](ci.md)). To check a KpqC implementation against pinned reference KATs, use `pqproof impl` ([impl.md](impl.md)).
