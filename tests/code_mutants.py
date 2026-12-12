#!/usr/bin/env python3
# code_mutants.py: one small change per copy in the rule code or the --verify evidence check, then the tests that should catch it.
# A survivor means no test guards that code. The weekly workflow .github/workflows/code-mutants.yml runs it.
#   python3 -I tests/code_mutants.py                 모든 변이(동시에 -j 개)
#   python3 -I tests/code_mutants.py --only m03,m06 --json out.json --keep
# 변이 표(MUTANTS)는 (번호, 파일, 찾을 글, 바꿀 글, 설명). 찾을 글이 파일에 꼭 한 번 있어야 한다. 아니면 표가 낡은 것이라 종료 2.
# Rule mutants skip the hash-pinned tests and the verdict golden file: any rule file change fails them, which would hide whether a
# behaviour test caught it. A row with a sixth field names its own tests (the --verify rows).
# 작업은 임시 폴더의 사본에서만 하고 저장소는 읽기만 한다. 표준 라이브러리만 쓴다.
# 종료: 0 모두 잡힘 · 1 살아남은 변이 있음 · 2 표·사용법 오류
"""Plant small code mutations in the rule code and the --verify evidence check, and count the ones the tests miss."""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COPY = ("prove.sh", "prove.py", "pqlite", "scan", "src", "tests", "tools", "examples", "CHANGELOG.md")
TESTS = ("test_rules", "test_rule_sync", "test_testpaths")  # 모듈 이름(run_unit.py 에는 "이름.*" 로 넘긴다)
RECEIPT_TESTS = ("test_receipt", "test_evidence_strict", "test_golden")
MUTANTS = [
    ("m01", "scan/residue.sh", "|[Bb][Rr][Aa][Ii][Nn][Pp][Oo][Oo][Ll]|", "|", "G-CURVE 에서 brainpool 대안 삭제"),
    ("m02", "scan/residue.sh", '|ssh-dss|ElGamal|ECIES@@', '|ssh-dss@@', "G-DH-DSA 에서 ElGamal·ECIES 삭제"),
    ("m03", "pqlite/rules.py", "HYB_WINDOW = 12", "HYB_WINDOW = 40", "하이브리드 창 12줄을 40줄로"),
    ("m04", "pqlite/rules.py", "MIN_COMMON = 0.5", "MIN_COMMON = 0.05", "a-input 공통 파일 50% 를 5% 로"),
    ("m05", "pqlite/verify.py", r'SECLEVEL\s*=\s*0\b', r'SECLEVEL\s*=\s*00\b', "보안 수준 0 규칙이 00 만 보게"),
    ("m06", "pqlite/rules.py", r'publicEncrypt\s*\(|', "", "허용 목록 쓰기 경로에서 publicEncrypt 삭제"),
    ("m07", "scan/test-paths.ere", "|/conftest[.]py$", "", "시험 경로에서 conftest.py 삭제"),
    ("m08", "scan/residue.sh", "RES_WRITEOPS='ENCRYPT_MODE|WRAP_MODE|initSign|", "RES_WRITEOPS='ENCRYPT_MODE|WRAP_MODE|",
     "residue 쓰기 연산에서 initSign 삭제"),
    ("m09", "scan/residue.sh", "같은 줄 ML-KEM 이면 하이브리드 허용)@@[Mm][Ll][-_]?[Kk][Ee][Mm]", "같은 줄 ML-KEM 이면 하이브리드 허용)@@",
     "G-X25519 같은 줄 ML-KEM 허용 삭제"),
    ("m10", "scan/residue.sh", 'if (b ~ /\\.sql$/) return "sql"', 'if (b ~ /\\.sqlx$/) return "sql"', "SQL 주석(--)을 코드로"),
    ("m11", "scan/residue.sh", "if ((ISLEG || CODE ~ ALLOWLINE) && CODE !~ ALLOWWR)", "if (ISLEG && CODE !~ ALLOWWR)", "같은 줄 legacy 허용 삭제"),
    ("m12", "scan/residue.sh", ")(RS|ES|PS)(256|384|512)", ")(RS|ES)(256|384|512)", "G-JWT-ALG 에서 PS 삭제"),
    ("m13", "pqlite/verify.py", '(?:--insecure|-k)', '(?:--insecure)', "curl -k 규칙 삭제"),
    ("m14", "pqlite/verify.py", 'OLD_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}', 'OLD_PROTOCOLS = {"sslv2", "sslv3", "tlsv1"}',
     "nginx 옛 프로토콜에서 TLSv1.1 삭제"),
    ("m15", "pqlite/verify.py", "GODEBUG_DEFAULT_MIN = 23", "GODEBUG_DEFAULT_MIN = 20", "godebug default 문턱 Go 1.23 을 1.20 으로"),
    ("m16", "pqlite/rules.py", "range(line + 1, line + 4)", "range(line + 1, line + 5)", "허용 목록 쓰기 경로를 아래 4줄까지"),
    ("m17", "pqlite/rules.py", 'LEGACY_FILE = re.compile(r"(?:^|/)Legacy', 'LEGACY_FILE = re.compile(r"Legacy', "Legacy*.java 이름 규칙의 경로 앞 경계 삭제"),
    ("m18", "pqlite/rules.py", '"G-X25519", "G-DH-DSA"]', '"G-X25519"]', "공개키 9계열에서 G-DH-DSA 삭제"),
    ("m19", "src/pqproof/sarif.py", '"G-DH-DSA", "G-WEAK-PQC"}', '"G-DH-DSA"}', "SARIF 가 세는 규칙에서 G-WEAK-PQC 삭제"),
    ("m20", "src/pqproof/deps.py", '"/usr/local/opt/openssl@3/bin/openssl", ', "", "doctor 의 OpenSSL 후보에서 한 곳 삭제"),
    ("m21", "pqlite/verify.py", r'r"\bX509(?:Extended)?TrustManager\b|', r'r"\bX509ExtendedTrustManager\b|', "trust-all 규칙이 X509TrustManager 를 놓치게"),
    ("m22", "scan/residue.sh", "if (ISTEST) { add(r, \"TEST\", FNR, s); continue }", "", "시험 경로 줄을 TEST 로 따로 세지 않게"),
    # 규칙 묶음 2(교차 리뷰 X01·X02·X03·X04·X06·X07·X09)
    ("m23", "pqlite/rules.py", "ALLOWLINE.search(code_part(text))", "ALLOWLINE.search(text)", "이름 규칙이 주석의 legacy 도 세게(X01)"),
    ("m24", "scan/residue.sh", "&& CODE !~ ALLOWWR)", ")", "residue 이름 규칙이 모든 언어 쓰기 연산을 안 보게(X01)"),
    ("m25", "scan/skip-dirs", "main /src/main/\n", "", "운영 소스 표시를 지워 src/main 아래 산출물 이름 폴더도 건너뛰게(X02·X03)"),
    ("m26", "pqlite/rules.py", 'if threat in ("쇼어로 깨짐", CBOM_WEAK_PQC):', 'if threat == "쇼어로 깨짐":', "cbom-scan 의 보안레벨 3 미만 행을 참고로(X07)"),
    ("m27", "pqlite/rules.py", "        if part not in CBOM_FLAGS:\n            break", "        if part not in CBOM_FLAGS:\n            continue",
     "비고 맨 앞이 아닌 '테스트·예제'도 표시로(X06)"),
    ("m28", "pqlite/rules.py", 'if norm == ".." or norm.startswith("../"):', 'if norm == "..":', "상대 경로로 트리 밖을 가리키는 링크를 놓치게(X04)"),
    ("m29", "pqlite/rules.py", "                again += 1\n", "                continue\n", "residue 가 허용한 쓰기 경로 줄을 다시 세지 않게(X01)"),
    ("m30", "pqlite/skipdirs.py", "        if not parent_rel or beside_build:\n            return \"output\"",
     "        if True:\n            return \"output\"", "산출물 이름 폴더를 어디서나 건너뛰게(X02·X03·X09)"),
    # 규칙 묶음 2, 나머지(교차 리뷰 X11·X18·X19·X22·X23·X24·X26·X27·X30)
    ("m31", "pqlite/rules.py", '    if c and c[1] != "44":\n        return COMPOSITE_REASON', "", "복합 서명을 다른 허용 규칙으로 넘기게(X26)"),
    ("m32", "scan/residue.sh", "    if (index(substr(t, 4), d) == 0) INDOC = d\n", "", "여러 줄 독스트링을 첫 줄만 주석으로(X22)"),
    ("m33", "scan/test-paths.ere", "|/tests?[.]py$", "", "시험 경로에서 Django tests.py 삭제(X24)"),
    ("m34", "pqlite/verify.py", "TLS13 = 0x0304", "TLS13 = 0x0303", "TLS 1.2 상한을 약화로 안 보게(X18)"),
    ("m35", "pqlite/rules.py", '    if not re.search(r"\\w", cv):\n        return True', '    if not re.search(r"\\w", cv):\n        return False',
     "cbom 행의 주석·독스트링 판정 끄기(X22)"),
    ("m36", "scan/residue.sh", "ParameterSpec|Curve|[^A-Za-z0-9:]|$)", "ParameterSpec|Curve|[^A-Za-z]|$)", "G-EC 가 EC2·AWS::EC2 를 다시 잡게(X23)"),
    ("m37", "scan/profiles.json", '"kem": ["E-MLKEM1024"],', '"kem": ["E-MLKEM768", "E-MLKEM1024"],', "cnsa2 프로필이 ML-KEM-768 도 세게(X11)"),
    ("m38", "pqlite/rules.py", '(it["tool"] == "cbom-scan" and "일반 패턴" not in it["note"])', '(it["tool"] == "cbom-scan")',
     "EXPECT_FROM=api 가 이름만 맞은 일반 패턴 행도 세게(X30)"),
    ("m39", "pqlite/rules.py", '            status, reason = "review", UNRESOLVED_KEY\n', '            status = "check"\n',
     "열지 못한 키 자료를 다시 '확인'으로(X27)"),
    ("m40", "scan/residue.sh", "|(^|[^A-Za-z0-9])(ed25519|ed448|eddsa|curve25519|ED25519|ED448)@@", "@@",
     "G-EDDSA 가 소문자 ed25519 를 놓치게(X19)"),
    # 0.2.0 공개 전 리뷰(main 아래 의존성 이름 폴더, 시험 경로 키 짝, 한 트리 점검 링크)
    ("m41", "pqlite/skipdirs.py", '                return "output" if beside_build else None', '                return "any"',
     "main 아래 venv 같은 이름 폴더를 늘 건너뛰게"),
    ("m42", "pqlite/skipdirs.py", '            return "any" if not parent_rel or beside_build else "output"', '            return "any"',
     "엉뚱한 곳의 의존성 폴더를 세지 않게"),
    ("m43", "scan/cbom-scan.sh", '      $8 = f n (r == "" ? "" : sep r) }', '      $8 = n ($8 == "" ? "" : sep $8) }',
     "인증서 짝 비고를 시험 표시 앞에 붙이게"),
    ("m44", "pqlite/rules.py", 'elif in_st in ("pass", "review", "na"):', 'elif in_st in ("pass", "review"):',
     "한 트리 점검에서 트리 밖 코드 링크를 미판정으로 안 올리게"),
    # --verify evidence check: each row names the tests that catch it
    ('m45', 'pqlite/receipt.py', '    if "undecided" in statuses:\n        return "undecided"\n',
     '', '판정 합성이 undecided 를 pass 로', RECEIPT_TESTS),
    ('m46', 'pqlite/receipt.py', 'ok = digest == item["sha256"] and len(data) == item["bytes"]',
     'ok = len(data) == item["bytes"]', '같은 크기로 바꾼 산출물을 놓치게', RECEIPT_TESTS),
    ('m47', 'pqlite/receipt.py', '        if path not in listed:\n            out.append((False, f"{path}: in the receipt directory but not in the receipt"))',
     '        if False:\n            out.append((False, f"{path}: in the receipt directory but not in the receipt"))', '목록에 없는 파일을 놓치게', RECEIPT_TESTS),
    ('m48', 'pqlite/receipt.py', 'out.append((got == receipt["receipt_id"], ',
     'out.append((True, ', 'receipt_id 재계산 불일치를 통과로', RECEIPT_TESTS),
    ('m49', 'pqlite/receipt.py', 'out.append((got == inp["tree_sha256"], ',
     'out.append((True, ', 'in/ 트리 해시 불일치를 통과로', RECEIPT_TESTS),
    ('m50', 'pqlite/receipt.py', '        return _impl_consistency(r)\n    out = []\n    want = derive_verdict(r["checks"])\n    if r["verdict"] != want:\n',
     '        return _impl_consistency(r)\n    out = []\n    want = derive_verdict(r["checks"])\n    if False:\n', '판정 칸과 검사 칸의 어긋남을 놓치게', RECEIPT_TESTS),
    ('m51', 'pqlite/receipt.py', 'bad = [(w, p, d) for w, p, d in refs if listed.get(p) != d]',
     'bad = []', 'receipt 안 *_sha256 참조를 안 맞춰 보게', RECEIPT_TESTS),
    ('m52', 'pqlite/receipt.py', 'same = raw == dumps(receipt).encode("utf-8")',
     'same = True', 'receipt.json 바이트가 도구 직렬화와 달라도 통과', RECEIPT_TESTS),
    ('m53', 'pqlite/receipt.py', 'same = page == render_html(receipt)',
     'same = True', 'receipt.html 을 다시 그려 비교하지 않게', RECEIPT_TESTS),
    ('m54', 'pqlite/receipt.py', '            out.append(f"c-classic is {by[\'c-classic\']}, but residue counts {left} classical lines")',
     '            pass', 'c-classic 과 residue 숫자 어긋남을 놓치게', RECEIPT_TESTS),
    ('m55', 'pqlite/receipt.py', 'if not single and "b-weakening" in by and (by["b-weakening"] == "pass") != (not r["weakening"]["deny"]):',
     'if False:', 'b-weakening 과 weakening.deny 어긋남을 놓치게', RECEIPT_TESTS),
    ('m56', 'pqlite/receipt.py', '        elif by["r-allow"] != want:',
     '        elif False:', 'r-allow 와 허용 항목 확인 기록 어긋남을 놓치게', RECEIPT_TESTS + ("test_allowlist",)),
    ('m57', 'pqlite/receipt.py', 'out.append((not vp, msg if not vp',
     'out.append((True, msg if not vp', '증적 판 기록 검사(version_problems) 전체를 통과로', RECEIPT_TESTS + ("test_versioning.FormatTwo",)),
    ('m58', 'pqlite/receipt.py', '    elif os.path.lexists(os.path.join(root, "deck.json")):',
     '    elif False:', 'deck_meta 없는 증적의 deck.json 을 놓치게', RECEIPT_TESTS),
    ('m59', 'pqlite/receipt.py', 'same = _read_nofollow(root, "README.txt").decode("utf-8") == render_readme(receipt)',
     'same = True', 'README.txt 를 다시 그려 비교하지 않게', RECEIPT_TESTS),
    ('m60', 'pqlite/receipt.py', '        if not stat.S_ISREG(st.st_mode):',
     '        if False:', '일반 파일이 아닌 산출물(FIFO 등)을 읽게', RECEIPT_TESTS),
    ('m61', 'pqlite/receipt.py', '    if any(part in ("", ".", "..") for part in rel.split("/")):',
     '    if False:', '산출물 경로의 .. 를 막지 않게', RECEIPT_TESTS),
    ('m62', 'pqlite/receipt.py', 'return os.open(parts[-1], flags | os.O_NOFOLLOW, dir_fd=fd)',
     'return os.open(parts[-1], flags, dir_fd=fd)', '산출물 심볼릭 링크를 따라가게', RECEIPT_TESTS),
    ('m63', 'pqlite/receipt.py', 'if r["tls"]["targets"] and by["b-tls"] == "pass" and not all(t.get("ok") for t in r["tls"]["targets"]):',
     'if False:', '실패한 TLS 대상이 있는데 b-tls pass 를 놓치게', RECEIPT_TESTS),
    ('m64', 'pqlite/receipt.py', '        if (by["a-cbom"] == "fail") != (fixed["blocking"] > 0 or not fixed["cbom_scan_ok"] or resolved_fail):',
     '        if False:', 'a-cbom 과 cbom.fixed.blocking 어긋남을 놓치게', RECEIPT_TESTS),
    ('m65', 'pqlite/receipt.py', '    if fv not in reads:',
     '    if False:', '읽지 못하는 증적 형식을 받게', RECEIPT_TESTS + ("test_versioning.FormatTwo",)),
]


def apply(root, rel, find, repl):
    path = os.path.join(root, *rel.split("/"))
    with open(path, encoding="utf-8") as f:
        text = f.read()
    n = text.count(find)
    if n != 1:
        return f"{rel}: anchor found {n} times (the mutant table is stale): {find[:60]!r}"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(find, repl))
    return None


def copy_tree(dst):
    for name in COPY:
        src = os.path.join(ROOT, name)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dst, name), ignore=shutil.ignore_patterns("__pycache__"))
        elif os.path.isfile(src):
            shutil.copy2(src, os.path.join(dst, name))


def run_tests(root, timeout, tests=TESTS):
    env = {k: v for k, v in os.environ.items() if k not in ("STRICT", "OUT", "ALLOW", "RESIDUE", "CBOM_SCAN")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    t = time.time()
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(root, "tests", "run_unit.py"), *(f"{t}.*" for t in tests)], capture_output=True, text=True,
                       errors="replace", timeout=timeout, env=env, stdin=subprocess.DEVNULL, cwd=root)
    line = next((x for x in reversed(r.stdout.splitlines()) if x.startswith("unit: ")), "")
    return r.returncode, line, r.stdout + r.stderr, time.time() - t


def one(work, m, timeout):
    mid, rel, find, repl, what = m[:5]
    d = os.path.join(work, mid)
    os.makedirs(d)
    copy_tree(d)
    bad = apply(d, rel, find, repl)
    if bad:
        return {"id": mid, "file": rel, "what": what, "status": "STALE", "detail": bad, "seconds": 0}
    try:
        code, line, log, secs = run_tests(d, timeout, m[5] if len(m) > 5 else TESTS)
    except subprocess.TimeoutExpired:
        return {"id": mid, "file": rel, "what": what, "status": "TIMEOUT", "detail": f"no result in {timeout}s", "seconds": timeout}
    with open(os.path.join(d, "unit.log"), "w", encoding="utf-8") as f:
        f.write(log)
    return {"id": mid, "file": rel, "what": what, "status": "KILLED" if code != 0 else "SURVIVED", "detail": line,
            "seconds": round(secs, 1)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="PQ-Proof code mutants")
    ap.add_argument("--only", default="", help="comma separated mutant ids")
    ap.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--json", default=None, help="write the results as JSON")
    ap.add_argument("--keep", action="store_true", help="keep the work folder")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--baseline", action="store_true", help="also run the tests on an unmutated copy (must pass)")
    a = ap.parse_args(argv)
    muts = MUTANTS
    if a.only:
        want = {x.strip() for x in a.only.split(",") if x.strip()}
        unknown = want - {m[0] for m in MUTANTS}
        if unknown:
            print(f"unknown mutant ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        muts = [m for m in MUTANTS if m[0] in want]
    work = tempfile.mkdtemp(prefix="pqproof-codemut-")
    t0 = time.time()
    tests = tuple(dict.fromkeys(t for m in muts for t in (m[5] if len(m) > 5 else TESTS)))
    print(f"PQ-Proof code mutants: {len(muts)} · tests {' '.join(tests)} · jobs {a.jobs} · work {work}")
    if a.baseline:
        base = os.path.join(work, "baseline")
        os.makedirs(base)
        copy_tree(base)
        code, line, _, _ = run_tests(base, a.timeout, tests)
        print(f"baseline: exit {code} {line}")
        if code != 0:
            print("the unmutated copy fails its own tests; fix that first", file=sys.stderr)
            return 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        rows = list(ex.map(lambda m: one(work, m, a.timeout), muts))
    for r in rows:
        print(f"{r['status']:<9}{r['id']}  {r['file']:<22}{r['what']}  {r['detail']}")
    count = {s: sum(1 for r in rows if r["status"] == s) for s in ("KILLED", "SURVIVED", "STALE", "TIMEOUT")}
    print(f"code mutants: killed {count['KILLED']}/{len(rows)} · survived {count['SURVIVED']} · stale {count['STALE']} · timeout {count['TIMEOUT']} · "
          f"{time.time() - t0:.1f}s")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"format": "pqproof code mutants 1", "tests": list(tests), "counts": count, "results": rows}, f, ensure_ascii=False,
                      indent=1)
    if a.keep:
        print(f"kept: {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)  # 이 실행이 mkdtemp 로 만든 자기 폴더만 지운다
    return 2 if count["STALE"] else (1 if count["SURVIVED"] or count["TIMEOUT"] else 0)


if __name__ == "__main__":
    sys.exit(main())
