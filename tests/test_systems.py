"""SYSTEMS=<파일>(KISA 가이드 초안 K3·K7·K15·K16): 파일 읽기와 오류, 경로·TLS 대상·허용 목록 항목의 시스템, 시스템별 집계,
그리고 examples/ 로 돌린 증적의 CBOM·CycloneDX·receipt 칸과 --verify 의 다시 풀기. 판정은 바뀌지 않는다."""
import ast
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import allowlist as al  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import rules  # noqa: E402
from pqlite import scan as scanmod  # noqa: E402
from pqlite import systems as S  # noqa: E402
from pqlite import tlsprobe as T  # noqa: E402

CLASSIC = str(PROOF / "examples" / "classic")
DEFS = {"systems": [{"name": "봉인 서비스", "paths": ["src/main/java/**"], "tls": ["127.0.0.1:8443"], "owner": "보안팀",
                     "plan": "2027-06 ML-KEM 전환 완료 목표"},
                    {"name": "배포 도구", "paths": ["tools/**", "*.toml"]},
                    {"name": "겹침", "paths": ["tools/sign_manifest.py"]}]}


def raw(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


def ko_env(**kw):
    """The environment for a judging run whose Korean screen lines a test reads: without PQPROOF_LANG the locale would pick the
    language (English under en_US.UTF-8, as on GitHub's macOS runners)."""
    return dict(os.environ, PQPROOF_LANG="ko", **kw)


class Load(unittest.TestCase):
    def test_good_file(self):
        defs = S.load(raw(DEFS))
        self.assertEqual([d["name"] for d in defs], ["봉인 서비스", "배포 도구", "겹침"])
        self.assertEqual(defs[1], {"name": "배포 도구", "paths": ["tools/**", "*.toml"], "tls": [], "owner": None, "plan": None})

    def test_errors_are_usage_errors(self):
        bad = {
            "not json": b"{systems: []}",
            "duplicate name": raw({"systems": [{"name": "a"}, {"name": "a"}]}),
            "duplicate key": b'{"systems": [{"name": "a", "name": "b"}]}',
            "paths not a list": raw({"systems": [{"name": "a", "paths": "src/**"}]}),
            "name not text": raw({"systems": [{"name": 3}]}),
            "unknown field": raw({"systems": [{"name": "a", "path": ["src/**"]}]}),
            "unknown top": raw({"systems": [], "x": 1}),
            "absolute path": raw({"systems": [{"name": "a", "paths": ["/etc/**"]}]}),
            "path escape": raw({"systems": [{"name": "a", "paths": ["src/../../x"]}]}),
            "bad tls": raw({"systems": [{"name": "a", "tls": ["pay.example.com"]}]}),
            "control char": raw({"systems": [{"name": "a\nb"}]}),
            "bidi control": raw({"systems": [{"name": "pay\u202egnp"}]}),
            "reserved name": raw({"systems": [{"name": S.UNASSIGNED}]}),
            "not utf-8": b'{"systems": [{"name": "\xff"}]}',
            "too big": b" " * (S.MAX_BYTES + 1),
            "empty glob": raw({"systems": [{"name": "a", "paths": ["./"]}]}),
            "formula name": raw({"systems": [{"name": "=HYPERLINK(1)"}]}),
            "context injection": raw({"systems": [{"name": "x; status=allow"}]}),
            "too many paths": raw({"systems": [{"name": "a", "paths": [f"p{i}/**" for i in range(S.MAX_ITEMS + 1)]}]}),
            "too many in total": raw({"systems": [{"name": f"s{i}", "paths": [f"p{j}/**" for j in range(S.MAX_ITEMS)]}
                                                  for i in range(S.MAX_TOTAL // S.MAX_ITEMS + 1)]}),
            "deep nesting": b'{"systems": ' + b"[" * 100000 + b"]" * 100000 + b"}",
            "huge integer": b'{"systems": [{"name": "a", "owner": ' + b"1" * 5000 + b"}]}",
            "NFC and NFD name": raw({"systems": [{"name": "\uac00"}, {"name": "\u1100\u1161"}]}),
            "same TLS address twice": raw({"systems": [{"name": "a", "tls": ["h:1"]}, {"name": "b", "tls": ["H:1"]}]}),
            "dot path": raw({"systems": [{"name": "a", "paths": ["."]}]}),
            "dot dot-slash path": raw({"systems": [{"name": "a", "paths": ["./."]}]}),
            "empty segment": raw({"systems": [{"name": "a", "paths": ["a//b"]}]}),
            "empty segment folder": raw({"systems": [{"name": "a", "paths": ["a//b/"]}]}),
            "lone surrogate name": b'{"systems": [{"name": "a\\ud800"}]}',
            "lone surrogate plan": b'{"systems": [{"name": "a", "plan": "\\udfff"}]}',
        }
        for why, data in bad.items():
            with self.subTest(why):
                with self.assertRaises(S.SystemsError):
                    S.load(data)
        # Reversed ranges read differently by Python version (3.9-3.10 raise re.error, 3.11+ give an empty range), so they are a usage error on every version.
        for p in ("[z-a]", "[a-/]", "src/[!c-a]/**"):
            with self.subTest(p):
                with self.assertRaises(S.SystemsError) as e:
                    S.load(raw({"systems": [{"name": "a", "paths": [p]}]}))
                self.assertIn("대괄호 범위", str(e.exception))
        for p in ("[a-z]*", "[]-a]", "a[b", "[0-9a-c]/**"):
            S.load(raw({"systems": [{"name": "a", "paths": [p]}]}))

    def test_params_turn_file_errors_into_usage_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            pathlib.Path(p).write_text('{"systems": [{"name": "a"}, {"name": "a"}]}', encoding="utf-8")
            with self.assertRaises(prove.UsageError) as e:
                prove.Params({"SYSTEMS": p})
            self.assertIn("SYSTEMS", str(e.exception))
            with self.assertRaises(prove.UsageError):
                prove.Params({"SYSTEMS": os.path.join(d, "none.json")})
            with self.assertRaises(prove.UsageError):
                prove.Params({"SYSTEMS": d})
            self.assertIsNone(prove.Params({}).systems_defs)


class Assign(unittest.TestCase):
    def setUp(self):
        self.defs = S.load(raw(DEFS))

    def test_first_match_and_unassigned(self):
        self.assertEqual(S.of_loc(self.defs, "src/main/java/demo/sealer/Sealer.java:16"), "봉인 서비스")
        self.assertEqual(S.of_loc(self.defs, "tools/sign_manifest.py:13"), "배포 도구", "the first system in the file wins")
        self.assertEqual(S.of_loc(self.defs, "osv-scanner.toml"), "배포 도구")
        self.assertEqual(S.of_loc(self.defs, "pom.xml:3"), S.UNASSIGNED)
        self.assertEqual(S.of_target(self.defs, {"addr": "127.0.0.1:8443"}), "봉인 서비스")
        self.assertEqual(S.of_target(self.defs, {"addr": "127.0.0.1:9443"}), S.UNASSIGNED)
        mixed = S.load(raw({"systems": [{"name": "결제", "tls": ["Pay.Example.com:443"]}]}))
        self.assertEqual(S.of_target(mixed, {"addr": "pay.example.COM:443"}), "결제", "host names are case-insensitive")
        self.assertEqual(S.of_entry(self.defs, {"targets": ["tools/sign_manifest.py:13", "src/main/java/A.java:1-4,9",
                                                            "tools/b.py"]}), ["배포 도구", "봉인 서비스"])

    def test_masked_rows_keep_folder_rule_literal_mask_and_ranges(self):
        # scan.py writes every character outside [A-Za-z0-9._/-] as '?'. A masked spot matches only a literal '?' (so v1/ is not a two-letter Hangul folder),
        # and bracket ranges stay unmasked so [a-가] does not become a reversed range.
        defs = {"systems": [{"name": "L", "paths": ["legacy app"]}, {"name": "P", "paths": ["결제"]}, {"name": "Q", "paths": ["배송/**"]},
                            {"name": "R", "paths": ["src/[a-가]*.java"]}]}
        want = {"legacy?app/X.java:3": "L", "legacy app/X.java:3": "L", "legacyXapp/X.java:3": S.UNASSIGNED, "??/P.java:1": "P",
                "결제/P.java:1": "P", "v1/x.java:1": S.UNASSIGNED, "??/Q.java:1": "P", "src/b.java:2": "R", "src/Z.java:2": S.UNASSIGNED}
        got = {loc: S.of_loc(S.load(raw(defs)), loc) for loc in want}
        self.assertEqual(got, want)
        code = ("import json, sys; sys.path.insert(0, sys.argv[1]); from pqlite import systems as S; d = S.load(sys.argv[2].encode()); "
                "print(json.dumps({x: S.of_loc(d, x) for x in json.loads(sys.argv[3])}, ensure_ascii=False))")
        for py in [x for x in ("/usr/bin/python3",) if os.access(x, os.X_OK)]:
            with self.subTest(py):
                run = subprocess.run([py, "-c", code, str(PROOF), json.dumps(defs), json.dumps(list(want))], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(json.loads(run.stdout), want)

    def test_globs_are_compiled_once(self):
        defs = {"systems": [{"name": f"s{i}", "paths": [f"svc{i}/**", f"*.k{i}"]} for i in range(500)]}
        rows = [f"other{n}/A.java:{n}" for n in range(200)]
        code = ("import json, sys; sys.path.insert(0, sys.argv[1]); from pqlite import systems as S; d = S.load(sys.argv[2].encode()); "
                "S._matcher.cache_clear(); [S.of_loc(d, x) for x in json.loads(sys.argv[3])]; i = S._matcher.cache_info(); print(i.misses, i.hits)")
        for py in dict.fromkeys([sys.executable] + [x for x in ("/usr/bin/python3",) if os.access(x, os.X_OK)]):
            with self.subTest(py):
                run = subprocess.run([py, "-c", code, str(PROOF), json.dumps(defs), json.dumps(rows)], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout.split(), ["1000", str(1000 * 200 - 1000)])

    def test_cyclonedx_system_suffix(self):
        defs = S.load(raw({"systems": [{"name": "L", "paths": ["k.pem:12"]}]}))

        def doc(ctx):
            occ = {"location": "k.pem:12", "line": 3, "additionalContext": ctx}
            return {"components": [{"name": "rsa", "evidence": {"occurrences": [occ]}, "properties": [{"name": "pqproof:system", "value": "L"}]}]}

        self.assertEqual(rc._cdx_system_problems(S, defs, "p", doc("system=L")), [], "a context that is only the system")
        self.assertEqual(rc._cdx_system_problems(S, defs, "p", doc("status=block; system=L")), [], "file name k.pem:12, line 3")
        self.assertEqual(len(rc._cdx_system_problems(S, defs, "p", doc("status=block; system=LL"))), 1)
        self.assertEqual(len(rc._cdx_system_problems(S, defs, "p", doc("status=block; xsystem=L"))), 1)

    def test_cyclonedx_rows_sharing_one_occurrence_key(self):
        defs = S.load(raw({"systems": [{"name": f"s{i}", "paths": [f"gen/F{i}_{j}.java" for j in range(10)]} for i in range(100)]
                          + [{"name": "a", "paths": ["a"]}]}))
        same = {("app.py", 1): ["app.py:1"] * 300}
        clash = {("a", 1): ["a:" + "0" * n + "1" for n in range(300)]}
        for orig, name in ((same, S.UNASSIGNED), (clash, "a")):
            k = next(iter(orig))
            occ = [{"location": k[0], "line": k[1], "additionalContext": "status=block; system=" + name}] * 300
            doc = {"components": [{"name": "rsa", "evidence": {"occurrences": occ}, "properties": [{"name": "pqproof:system", "value": name}]}]}
            calls = []
            counting = types.SimpleNamespace(of_loc=lambda d, x, calls=calls: calls.append(x) or S.of_loc(d, x))
            self.assertEqual(rc._cdx_system_problems(counting, defs, "p", doc, orig), [])
            self.assertEqual(len(calls), len(set(orig[k])), "one of_loc per distinct table location")
        defs = S.load(raw({"systems": [{"name": "결제", "paths": ["unknown"]}]}))
        occ = [{"location": "unknown", "additionalContext": "system=결제"}] * 2
        doc = {"components": [{"name": "rsa", "evidence": {"occurrences": occ}, "properties": [{"name": "pqproof:system", "value": "결제"}]}]}
        got = rc._cdx_system_problems(S, defs, "p", doc, {("unknown", None): ["", "unknown"]})
        self.assertTrue(any("different systems" in x for x in got), got)

    def test_summary(self):
        rows = [("src/main/java/A.java:1", "block", ""), ("src/main/java/A.java:1", "block", ""),
                ("tools/a.py:2", "allow", "허용 목록 #1(boundary): partner"), ("tools/a.py:3", "review", "허용 목록 #1(boundary)에 있으나"),
                ("tools/a.py:4", "allow", rules.HYBRID_REASON), ("pom.xml:1", "block", "")]
        targets = [{"target": "127.0.0.1:8443#tofu", "addr": "127.0.0.1:8443", "ok": True, "why": []},
                   {"target": "127.0.0.1:9443", "addr": "127.0.0.1:9443", "ok": False,
                    "why": ["인증서 검증 실패로 재지 못함(하이브리드 전용 제시, trust=system): x"]}]
        got = {x["name"]: x for x in S.summary(self.defs, rows, targets)}
        self.assertEqual(list(got), ["봉인 서비스", "배포 도구", "겹침", S.UNASSIGNED])
        self.assertEqual((got["봉인 서비스"]["blocking"], got["봉인 서비스"]["tls"]), (1, [{"target": "127.0.0.1:8443#tofu", "state": "pass"}]))
        self.assertEqual((got["배포 도구"]["blocking"], got["배포 도구"]["allowed"]), (0, 2), "a hybrid allow is not an allowlist entry")
        self.assertEqual((got[S.UNASSIGNED]["blocking"], got[S.UNASSIGNED]["tls"][0]["state"]), (1, "unmeasured"))
        self.assertNotIn(S.UNASSIGNED, [x["name"] for x in S.summary(self.defs, rows[:1], [])], "no unassigned row when nothing is unassigned")

    def test_tls_state_follows_b_tls(self):
        self.assertEqual(S.summary(self.defs, [], [])[0]["tls"], [{"target": "127.0.0.1:8443", "state": "not_probed"}])
        timeout = [{"target": "127.0.0.1:8443", "addr": "127.0.0.1:8443", "ok": False, "why": ["도구 오류"]}]
        self.assertEqual(S.summary(self.defs, [], timeout)[0]["tls"][0]["state"], "fail")
        self.assertEqual(S.summary(self.defs, [], timeout, tls_valid=False)[0]["tls"][0]["state"], "unmeasured")
        passed = [dict(timeout[0], ok=True, why=[])]
        self.assertEqual(S.summary(self.defs, [], passed, tls_valid=False)[0]["tls"][0]["state"], "unmeasured")
        self.assertEqual(S.tls_text([{"target": "a:1", "state": "not_probed"}]), "a:1 재지 않음(TLS_TARGETS에 없음)")

    def test_unused_entries_are_warned(self):
        self.assertEqual([x for x in S.unmatched(self.defs, [], ["127.0.0.1:8443"]) if x["kind"] == "tls"], [],
                         "an address in TLS_TARGETS is not unmatched even when the probe stopped before it")
        got = S.unused(S.unmatched(self.defs, ["src/main/java/A.java"], []))
        self.assertEqual([ko for ko, _ in got], ["봉인 서비스: tls 127.0.0.1:8443 는 TLS_TARGETS 에 없어 재지 않았다",
                                                 "배포 도구: paths tools/** 에 맞는 파일이 없다", "배포 도구: paths *.toml 에 맞는 파일이 없다",
                                                 "겹침: paths tools/sign_manifest.py 에 맞는 파일이 없다"])

    def test_compiled_globs_match_like_path_match(self):
        from pqlite import allowlist as al
        globs = ["src/**", "*.toml", "tools", "tools/**", "a/*/c.py", "data", "src/main/java/**", "x?.py", "[ab].txt", "docs/",
                 "deep/**/leaf.go", "README.md", "src/main"]
        rels = ["src/a.py", "src", "osv-scanner.toml", "sub/osv-scanner.toml", "tools/x.py", "tools", "toolsx/y", "a/b/c.py",
                "a/b/d/c.py", "data/x", "x/data/y", "xa.py", "a.txt", "c.txt", "docs/i.md", "deep/a/b/leaf.go", "deep/leaf.go",
                "README.md", "x/README.md", "src/main/k.java", "src/mainx"]
        for g in globs:
            p = al.Exclusions.norm(g)
            for rel in rels:
                with self.subTest(glob=p, rel=rel):
                    self.assertEqual(S.glob_matches(p, rel), al.path_match(p, rel))

    def test_planned_targets_and_inventory(self):
        got = S.summary(self.defs, [], [], tls_valid=False, planned=["127.0.0.1:8443"])
        self.assertEqual(got[0]["tls"], [{"target": "127.0.0.1:8443", "state": "unmeasured"}])
        self.assertEqual([x["tls"] for x in S.summary(self.defs, [], [], with_tls=False)], [[], [], []], "inventory has no TLS rows")
        disagree = {"target": "127.0.0.1:8443", "addr": "127.0.0.1:8443", "ok": True, "why": [], "openssl": {"ok": True},
                    "openssl_agrees": False}
        self.assertEqual(S.target_state(disagree), "unmeasured")
        self.assertEqual(S.target_state(dict(disagree, openssl_agrees=True)), "pass")
        self.assertEqual(S.target_state(dict(disagree, openssl=None, openssl_agrees=None)), "pass")

    def test_status_words_match_the_cbom_table(self):
        for label, code in S.STATUS_FROM_LABEL.items():
            self.assertEqual(rules.STATUS_LABEL[code], label, "pqlite/systems.py STATUS_FROM_LABEL must follow pqlite/rules.py STATUS_LABEL")
        self.assertTrue(rules.STATUS_LABEL and S.ALLOWED_PREFIX == "허용 목록 #")

    def test_every_allowlist_reason_starts_with_the_prefix(self):
        fn = next(n for n in ast.walk(ast.parse(pathlib.Path(rules.__file__).read_text(encoding="utf-8")))
                  if isinstance(n, ast.FunctionDef) and n.name == "merge_cbom")
        heads = [n.value.values[0].value for n in ast.walk(fn) if isinstance(n, ast.Assign) and isinstance(n.value, ast.JoinedStr)
                 and [getattr(t, "id", None) for t in n.targets] == ["head"]]
        self.assertGreaterEqual(len(heads), 3, heads)
        for h in heads:
            self.assertTrue(h.startswith(S.ALLOWED_PREFIX),
                            f"pqlite/systems.py ALLOWED_PREFIX must start every allowlist reason pqlite/rules.py merge_cbom writes: {h!r}")


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-systems-")
        cls.sys_file = os.path.join(cls.tmp, "systems.json")
        pathlib.Path(cls.sys_file).write_text(json.dumps(DEFS, ensure_ascii=False), encoding="utf-8")
        allow = os.path.join(cls.tmp, "allow.json")
        pathlib.Path(allow).write_text(json.dumps([{"where": "tools/sign_manifest.py:24", "why": "manifest signature kept for old clients",
                                                    "kind": "boundary"}]), encoding="utf-8")
        cls.cache = {}
        cls.out = os.path.join(cls.tmp, "with")
        cls.r, cls.code, _ = prove.run(CLASSIC, CLASSIC, prove.Params({"SYSTEMS": cls.sys_file, "ALLOW": allow, "RECON": "none"}),
                                       cls.out, cls.cache, quiet=True)
        cls.plain_out = os.path.join(cls.tmp, "without")
        cls.plain, cls.plain_code, _ = prove.run(CLASSIC, CLASSIC, prove.Params({"ALLOW": allow, "RECON": "none"}), cls.plain_out,
                                                 cls.cache, quiet=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_verdict_does_not_move(self):
        self.assertEqual((self.r["verdict"], self.code), (self.plain["verdict"], self.plain_code))
        self.assertEqual([c["status"] for c in self.r["checks"]], [c["status"] for c in self.plain["checks"]])
        self.assertEqual([c["actual"] for c in self.r["checks"]], [c["actual"] for c in self.plain["checks"]])

    def test_receipt_and_tables(self):
        sy = self.r["systems"]
        self.assertEqual(self.r["params"]["systems"], self.sys_file)
        self.assertEqual(sy["file"], "artifacts/systems.json")
        self.assertEqual(sy["file_sha256"], hashlib.sha256(pathlib.Path(self.sys_file).read_bytes()).hexdigest())
        got = {x["name"]: x for x in sy["summary"]}
        table = list(csv.reader(io.StringIO(pathlib.Path(self.out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
        blocking = {row[0] for row in table[1:] if row[5] == "막음"}
        self.assertEqual(sum(x["blocking"] for x in sy["summary"]), len(blocking))
        self.assertGreater(got["봉인 서비스"]["blocking"], 0)
        self.assertEqual({row[-1] for row in table[1:] if row[0].startswith("tools/")}, {"배포 도구"})
        self.assertEqual(got["배포 도구"]["allowed"], 1,
                         "pqlite/systems.py ALLOWED_PREFIX must be the start of the reason pqlite/rules.py merge_cbom writes for an allowlisted row")
        self.assertEqual(got["봉인 서비스"]["plan"], "2027-06 ML-KEM 전환 완료 목표")
        self.assertEqual(sy["allow_entries"], [{"n": 1, "systems": ["배포 도구"]}])
        csv_text = pathlib.Path(self.out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig")
        self.assertTrue(csv_text.splitlines()[0].endswith(",시스템"))
        cdx = json.loads(pathlib.Path(self.out, "tables", "cbom-fixed.cdx.json").read_text(encoding="utf-8"))
        props = {(p["name"], p["value"]) for c in cdx["components"] for p in c.get("properties", [])}
        self.assertIn(("pqproof:system", "봉인 서비스"), props)
        html = pathlib.Path(self.out, "receipt.html").read_text(encoding="utf-8")
        self.assertIn("시스템별 집계", html)
        self.assertIn("시스템별 집계", pathlib.Path(self.out, "tables", "report.md").read_text(encoding="utf-8"))

    def test_without_systems_nothing_changes_shape(self):
        self.assertNotIn("systems", self.plain)
        self.assertNotIn("systems", self.plain["params"])
        head = pathlib.Path(self.plain_out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig").splitlines()[0]
        self.assertFalse(head.endswith(",시스템"))
        self.assertNotIn("시스템별 집계", pathlib.Path(self.plain_out, "receipt.html").read_text(encoding="utf-8"))

    def test_verify_rebuilds_the_systems(self):
        res = rc.verify(self.out)
        self.assertEqual([w for ok, w in res if not ok], [])
        self.assertTrue(any(ok and w.startswith("systems match") for ok, w in res))
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        r["systems"]["summary"][0]["blocking"] += 1
        ok, why = rc.systems_record(self.out, r)
        self.assertFalse(ok)
        self.assertIn("systems.summary", why)
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        r["systems"]["allow_entries"][0]["systems"] = ["봉인 서비스"]
        self.assertFalse(rc.systems_record(self.out, r)[0])
        self.assertIsNone(rc.systems_record(self.plain_out, self.plain))

    def test_verify_catches_tampering_without_crashing(self):
        base = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))

        def tampered(edit):
            r = json.loads(json.dumps(base))
            edit(r)
            return r

        def moved(r):
            r["systems"]["summary"][0]["blocking"] += 1
            r["systems"]["summary"][-1]["blocking"] -= 1
            r["cbom"]["fixed"]["blocking"] += 7

        cases = {
            "whole field deleted": (tampered(lambda r: r.pop("systems")), "without the systems field"),
            "params only": (tampered(lambda r: r["systems"].update(source="other.json")), "params.systems and systems.source"),
            "sum mismatch": (tampered(moved), "add up to"),
            "rows mismatch": (tampered(lambda r: r["cbom"]["fixed"].update(rows=0)), "rows"),
            "allowlist deleted": (tampered(lambda r: r.pop("allowlist")), "systems.allow_entries"),
            "targets missing": (tampered(lambda r: r["tls"].pop("targets")), None),
            "not a dict": (tampered(lambda r: r.update(systems=[])), "cannot be checked again"),
        }
        for name, (r, want) in cases.items():
            with self.subTest(name):
                got = rc.systems_record(self.out, r)
                if want is None:
                    self.assertIsNotNone(got)
                    continue
                self.assertFalse(got[0], got)
                self.assertIn(want, got[1])
        no_params = tampered(lambda r: (r.pop("systems"), r["params"].pop("systems")))
        self.assertIn("artifacts/systems.json", rc.systems_record(self.out, no_params)[1], "the copy and the column still show SYSTEMS")
        csv_path = pathlib.Path(self.out, "tables", "cbom-fixed.csv")
        keep = csv_path.read_bytes()
        lines = keep.decode("utf-8-sig").splitlines()
        try:
            for name, text, want in (("short row", [lines[0], lines[1].split(",")[0]] + lines[2:], "length differs"),
                                     ("header deleted", lines[1:], "no 위치 and 용도·종류 columns"),
                                     ("system column edited", [lines[0], lines[1].rsplit(",", 1)[0] + ",겹침"] + lines[2:], "the definitions give")):
                with self.subTest(name):
                    csv_path.write_text("\n".join(text) + "\n", encoding="utf-8")
                    ok, why = rc.systems_record(self.out, base)
                    self.assertFalse(ok)
                    self.assertIn(want, why)
        finally:
            csv_path.write_bytes(keep)

    def test_unmatched_globs_are_recorded_and_checked(self):
        self.assertEqual(self.r["systems"]["unmatched"], [{"system": "봉인 서비스", "kind": "tls", "value": "127.0.0.1:8443"}])
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        r["systems"]["unmatched"].append({"system": "배포 도구", "kind": "paths", "value": "tools/**"})
        ok, why = rc.systems_record(self.out, r)
        self.assertFalse(ok)
        self.assertIn("systems.unmatched lists tools/**", why)
        html = pathlib.Path(self.out, "receipt.html").read_text(encoding="utf-8")
        self.assertIn("재지 않은 TLS 주소: 봉인 서비스 127.0.0.1:8443.", html)

    def test_report_md_escapes_the_unmatched_note(self):
        r = json.loads(json.dumps(self.r))
        r["systems"]["unmatched"] = [{"system": "a<img src=x>|b", "kind": "paths", "value": "[x](javascript:1)/**"}]
        md = prove.report_md(r, [], None)
        self.assertIn("a&lt;img src=x&gt;\\|b [x]\\(javascript:1)/**", md)
        self.assertNotIn("<img", md)

    def test_inventory_shows_systems_without_tls(self):
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "inv")
        buf = io.StringIO()
        from contextlib import redirect_stdout
        with redirect_stdout(buf):
            inv, _ = prove.inventory(CLASSIC, prove.Params({"SYSTEMS": self.sys_file, "RECON": "none"}, mode="check"), out)
        sy = inv["systems"]
        self.assertTrue(all(x["tls"] == [] for x in sy["summary"]))
        self.assertIn({"system": "봉인 서비스", "kind": "tls", "value": "127.0.0.1:8443"}, sy["unmatched"])
        screen = buf.getvalue()
        self.assertIn("시스템 봉인 서비스: 남은 기존 공개키 위치", screen)
        self.assertIn("경고  SYSTEMS 봉인 서비스: tls 127.0.0.1:8443 는 인벤토리에서 재지 않는다", screen)

    def tls_receipt(self):
        """TLS 대상 하나를 가진 꼴로 고친 receipt 와 그 tls.csv 를 쓴 사본 폴더."""
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tls")
        shutil.copytree(self.out, out)
        r = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
        t = {"target": "127.0.0.1:8443@localhost", "addr": "127.0.0.1:8443", "ok": True, "why": [], "openssl": None,
             "openssl_agrees": None}
        r["tls"]["targets"] = [t]
        r["params"]["tls_targets"] = [t["target"]]
        r["artifacts"].append({"path": "tables/tls.csv", "bytes": 0, "sha256": "0" * 64})
        defs = S.load(pathlib.Path(out, "artifacts", "systems.json").read_bytes())
        table = list(csv.reader(io.StringIO(pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
        h = table[0]
        rows = [(x[h.index("위치")], S.STATUS_FROM_LABEL.get(x[h.index("판정")], x[h.index("판정")]), x[h.index("허용·참고 사유")])
                for x in table[1:]]
        b_tls = next(c for c in r["checks"] if c["id"] == "b-tls")
        b_tls["status"] = "pass"
        sy = r["systems"]
        r["systems"] = S.record(defs, sy["source"], sy["file"], sy["file_sha256"], rows, [t], r["allowlist"]["entries"], True,
                                [t["addr"]], sy["unmatched"][:0])
        head = ["대상", "제시 그룹", "통과", "시스템"]
        lines = [head] + [[t["target"], g, "예", "봉인 서비스"] for g in ("a", "b", "c")]
        return out, r, lines

    @staticmethod
    def write_csv(path, lines):
        s = io.StringIO()
        csv.writer(s, lineterminator="\n").writerows(lines)
        pathlib.Path(path).write_text(s.getvalue(), encoding="utf-8")

    def test_tls_table_rows_and_system_column(self):
        out, r, lines = self.tls_receipt()
        tls_csv = os.path.join(out, "tables", "tls.csv")
        self.write_csv(tls_csv, lines)
        self.assertEqual(rc.systems_record(out, r)[0], True, rc.systems_record(out, r))
        for name, bad, want in (("target rows deleted", lines[:1], "three rows"),
                                ("one row deleted", lines[:3], "three rows"),
                                ("system column twice", [x + [x[-1]] for x in lines], "one 시스템 column")):
            with self.subTest(name):
                self.write_csv(tls_csv, bad)
                ok, why = rc.systems_record(out, r)
                self.assertFalse(ok)
                self.assertIn(want, why)
        self.write_csv(tls_csv, lines)
        fixed = os.path.join(out, "tables", "cbom-fixed.csv")
        table = list(csv.reader(io.StringIO(pathlib.Path(fixed).read_text(encoding="utf-8-sig"))))
        self.write_csv(fixed, [x + [x[-1]] for x in table])
        ok, why = rc.systems_record(out, r)
        self.assertFalse(ok)
        self.assertIn("one 시스템 column", why)

    def test_cyclonedx_property_is_a_trace(self):
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        r.pop("systems")
        r["params"].pop("systems")
        ok, why = rc.systems_record(self.out, r)
        self.assertFalse(ok)
        self.assertIn("pqproof:system in tables/cbom-fixed.cdx.json", why)

    def test_cyclonedx_trace_is_the_property_not_the_bytes(self):
        tree = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tree")
        shutil.copytree(CLASSIC, tree)
        pathlib.Path(tree, 'Dockerfile.x"pqproof:system').write_text('FROM debian:bullseye\nKeyPairGenerator.getInstance("RSA")\n',
                                                                      encoding="utf-8")
        out = os.path.join(os.path.dirname(tree), "out")
        r, code, _ = prove.run(tree, tree, prove.Params({"RECON": "none"}), out, {}, quiet=True)
        self.assertTrue(b'"pqproof:system"' in pathlib.Path(out, "tables", "cbom-fixed.cdx.json").read_bytes())
        self.assertNotEqual(code, 3)
        self.assertEqual([w for ok, w in rc.verify(out) if not ok], [])
        copy = os.path.join(os.path.dirname(tree), "copy")
        shutil.copytree(self.out, copy)
        cdx = pathlib.Path(copy, "tables", "cbom-fixed.cdx.json")
        cdx.write_text(cdx.read_text(encoding="utf-8").replace('"pqproof:system"', '"\\u0070qproof:system"'), encoding="utf-8")
        self.assertNotIn(b'"pqproof:system"', cdx.read_bytes())
        r = json.loads(pathlib.Path(copy, "receipt.json").read_text(encoding="utf-8"))
        r.pop("systems")
        r["params"].pop("systems")
        ok, why = rc.systems_record(copy, r)
        self.assertFalse(ok)
        self.assertIn("pqproof:system in tables/cbom-fixed.cdx.json", why)

    def test_a_note_with_system_text_is_not_a_trace(self):
        tree = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tree")
        shutil.copytree(CLASSIC, tree)
        pathlib.Path(tree, "tools", "gen.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                                         "key = rsa.generate_private_key(public_exponent=65537, key_size=2048); system=prod\n",
                                                         encoding="utf-8")
        for py in dict.fromkeys([sys.executable] + [x for x in ("/usr/bin/python3",) if os.access(x, os.X_OK)]):
            with self.subTest(py):
                out = os.path.join(os.path.dirname(tree), f"out-{len(os.listdir(os.path.dirname(tree)))}")
                run = subprocess.run(["bash", str(PROOF / "prove.sh"), tree, tree], capture_output=True, text=True,
                                     env=ko_env(PYTHON=py, OUT=out), timeout=600)
                self.assertIn("검증 증적 다시 확인: ok", run.stdout, run.stdout[-3000:])
                self.assertIn(b"; system=prod`", pathlib.Path(out, "tables", "cbom-fixed.cdx.json").read_bytes())
                ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                                     env=dict(os.environ, PYTHON=py), timeout=300)
                self.assertEqual(ver.returncode, 0, ver.stdout[-3000:])
        pathlib.Path(out, "tables", "cbom-fixed.csv").write_bytes(b"\xff\xfe")
        self.assertIsNone(rc.systems_record(out, json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))))

    def test_file_names_with_colon_line_or_hash_number(self):
        tree = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tree")
        shutil.copytree(CLASSIC, tree)
        key = subprocess.run([prove.default_openssl(), "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                             check=True, capture_output=True).stdout
        pathlib.Path(tree, "k.pem:12").write_bytes(key)
        pathlib.Path(tree, "tools", "key#2").write_bytes(key)
        sys_file = os.path.join(os.path.dirname(tree), "s.json")
        pathlib.Path(sys_file).write_text(json.dumps({"systems": [{"name": "콜론", "paths": ["k.pem:12"]},
                                                                  {"name": "샵", "paths": ["tools/key#2"]}]}), encoding="utf-8")
        for py in dict.fromkeys([sys.executable] + [x for x in ("/usr/bin/python3",) if os.access(x, os.X_OK)]):
            with self.subTest(py):
                out = os.path.join(os.path.dirname(tree), f"out-{len(os.listdir(os.path.dirname(tree)))}")
                run = subprocess.run(["bash", str(PROOF / "prove.sh"), tree, tree], capture_output=True, text=True,
                                     env=ko_env(PYTHON=py, OUT=out, SYSTEMS=sys_file), timeout=600)
                self.assertIn("검증 증적 다시 확인: ok", run.stdout, run.stdout[-3000:])
                table = list(csv.reader(io.StringIO(pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
                got = {row[0]: row[-1] for row in table[1:] if row[0].startswith(("k.pem:12", "tools/key#2"))}
                self.assertTrue(got)
                self.assertEqual({v for k, v in got.items() if k.startswith("k.pem")}, {"콜론"})
                self.assertEqual({v for k, v in got.items() if k.startswith("tools/key")}, {"샵"})
                ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                                     env=dict(os.environ, PYTHON=py), timeout=300)
                self.assertEqual(ver.returncode, 0, ver.stdout[-3000:])

    def test_locations_ending_in_colon_digits(self):
        # pqlite/cdx.py split_loc turns a trailing ':digits' into an int line and drops leading zeros ('ssh_host_rsa:01' becomes
        # 'ssh_host_rsa', line 1), so CycloneDX lookups split the table side with the same function.
        tree = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tree")
        shutil.copytree(CLASSIC, tree)
        d = os.path.join(tree, "keys")
        os.makedirs(d)
        o = prove.default_openssl()
        subprocess.run([o, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(d, "k.pem"), "-out",
                        os.path.join(d, "c.pem"), "-days", "30", "-subj", "/CN=prod"], check=True, capture_output=True)
        for alias, name in (("prod:007", "server.p12"), ("svc:05", "svc.p12")):
            subprocess.run([o, "pkcs12", "-export", "-in", os.path.join(d, "c.pem"), "-inkey", os.path.join(d, "k.pem"), "-name",
                            alias, "-out", os.path.join(d, name), "-passout", "pass:changeit"], check=True, capture_output=True)
        os.remove(os.path.join(d, "k.pem"))
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "x", "-f", os.path.join(tree, "ssh_host_rsa:01")],
                       check=True, capture_output=True)
        os.remove(os.path.join(tree, "ssh_host_rsa:01.pub"))
        subprocess.run([o, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(d, "k2.pem"), "-outform", "DER",
                        "-out", os.path.join(tree, "ssh_host_cert:01"), "-days", "30", "-subj", "/CN=a; system=x"],
                       check=True, capture_output=True)
        os.remove(os.path.join(d, "k2.pem"))
        os.remove(os.path.join(d, "c.pem"))
        sys_file = os.path.join(os.path.dirname(tree), "s.json")
        pathlib.Path(sys_file).write_text(json.dumps({"systems": [{"name": "키", "paths": ["*.p12"]}, {"name": "호스트", "paths": ["ssh_host_*"]}]}),
                                          encoding="utf-8")
        for py in dict.fromkeys([sys.executable] + [x for x in ("/usr/bin/python3",) if os.access(x, os.X_OK)]):
            for with_sys in (True, False):
                with self.subTest(py=py, systems=with_sys):
                    out = os.path.join(os.path.dirname(tree), f"out-{len(os.listdir(os.path.dirname(tree)))}")
                    env = ko_env(PYTHON=py, OUT=out, **({"SYSTEMS": sys_file} if with_sys else {}))
                    run = subprocess.run(["bash", str(PROOF / "prove.sh"), tree, tree], capture_output=True, text=True, env=env, timeout=600)
                    self.assertIn("검증 증적 다시 확인: ok", run.stdout, run.stdout[-3000:])
                    table = list(csv.reader(io.StringIO(pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
                    locs = [row[0] for row in table[1:]]
                    for want in ("keys/server.p12#prod:007", "keys/svc.p12#svc:05", "ssh_host_rsa:01:", "ssh_host_cert:01"):
                        self.assertTrue(any(x.startswith(want) for x in locs), (want, locs))
                    self.assertIn(b"system=x", pathlib.Path(out, "tables", "cbom-fixed.cdx.json").read_bytes())
                    if with_sys:
                        got = {row[0]: row[-1] for row in table[1:] if row[0].startswith(("keys/", "ssh_host_"))}
                        self.assertEqual({v for k, v in got.items() if k.startswith("keys/")}, {"키"})
                        self.assertEqual({v for k, v in got.items() if k.startswith("ssh_host_")}, {"호스트"})
                    ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                                         env=dict(os.environ, PYTHON=py), timeout=300)
                    self.assertEqual(ver.returncode, 0, ver.stdout[-3000:])

    def test_missing_or_odd_cyclonedx_file_is_a_failed_check(self):
        for name in ("deleted", "directory", "symlink loop"):
            with self.subTest(name):
                out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ev")
                shutil.copytree(self.out, out)
                f = os.path.join(out, "tables", "cbom-fixed.cdx.json")
                os.remove(f)
                if name == "directory":
                    os.mkdir(f)
                elif name == "symlink loop":
                    os.symlink("cbom-fixed.cdx.json", f)
                res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
                self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
                self.assertIn("FAIL systems cannot be checked again", res.stdout)

    def test_cyclonedx_occurrences_follow_the_cbom_rows(self):
        # Padded occurrences would be resolved again outside the glob_work limit (a stall): a location set that differs from the table must fail first.
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ev")
        shutil.copytree(self.out, out)
        r = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
        cdx = pathlib.Path(out, "tables", "cbom-fixed.cdx.json")
        doc = json.loads(cdx.read_text(encoding="utf-8"))
        occ = doc["components"][0]["evidence"]["occurrences"]
        occ.extend([occ[0]] * 1000)
        cdx.write_text(json.dumps(doc), encoding="utf-8")
        ok, why = rc.systems_record(out, r)
        self.assertFalse(ok)
        self.assertIn("are not the locations of its CBOM table", why)

    def test_cbom_table_without_use_column_and_empty_cyclonedx(self):
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ev")
        shutil.copytree(self.out, out)
        r = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
        for side in ("orig", "fixed"):
            tp = pathlib.Path(out, "tables", f"cbom-{side}.csv")
            table = list(csv.reader(io.StringIO(tp.read_text(encoding="utf-8-sig"))))
            i = table[0].index("용도·종류")
            buf = io.StringIO()
            csv.writer(buf, lineterminator="\n").writerows([row[:i] + row[i + 1:] for row in table])
            tp.write_text(buf.getvalue(), encoding="utf-8")
            cp = pathlib.Path(out, "tables", f"cbom-{side}.cdx.json")
            doc = json.loads(cp.read_text(encoding="utf-8"))
            doc["components"] = []
            cp.write_text(json.dumps(doc), encoding="utf-8")
        ok, why = rc.systems_record(out, r)
        self.assertFalse(ok)
        self.assertIn("no 위치 and 용도·종류 columns", why)

    def test_one_line_with_many_rows_stays_fast(self):
        tree = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tree")
        shutil.copytree(CLASSIC, tree)
        line = " ".join(f'Signature.getInstance("SHA{i}withRSA");' for i in range(300))
        pathlib.Path(tree, "src", "main", "java", "demo", "One.java").write_text(
            "import java.security.*; class One { void a() throws Exception { " + line + " } }\n", encoding="utf-8")
        sys_file = os.path.join(os.path.dirname(tree), "s.json")
        pathlib.Path(sys_file).write_text(json.dumps({"systems": [{"name": f"s{i}", "paths": [f"gen/F{i}_{j}.java" for j in range(10)]}
                                                                  for i in range(100)]}), encoding="utf-8")
        out = os.path.join(os.path.dirname(tree), "out")
        t = time.monotonic()
        run = subprocess.run(["bash", str(PROOF / "prove.sh"), tree, tree], capture_output=True, text=True,
                             env=ko_env(OUT=out, SYSTEMS=sys_file), timeout=600)
        ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=600)
        took = time.monotonic() - t
        self.assertIn("검증 증적 다시 확인: ok", run.stdout, run.stdout[-3000:])
        self.assertEqual(ver.returncode, 0, ver.stdout[-3000:])
        rows = list(csv.reader(io.StringIO(pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
        self.assertGreaterEqual(sum(row[0].startswith("src/main/java/demo/One.java:1") for row in rows), 300)
        self.assertLess(took, 300)

    def test_c2_forgery_exits_1(self):
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "c2")
        shutil.copytree(self.out, out)
        for name in ("cbom-orig.csv", "cbom-fixed.csv", "tls.csv"):
            t = pathlib.Path(out, "tables", name)
            rows = list(csv.reader(io.StringIO(t.read_text(encoding="utf-8-sig"))))
            buf = io.StringIO()
            csv.writer(buf, lineterminator="\n").writerows([x[:-1] for x in rows])
            t.write_text("\ufeff" + buf.getvalue(), encoding="utf-8")
        for side in ("orig", "fixed"):
            c = pathlib.Path(out, "tables", f"cbom-{side}.cdx.json")
            doc = json.loads(c.read_text(encoding="utf-8"))
            for comp in doc["components"]:
                comp["properties"] = [q for q in comp.get("properties", []) if q["name"] != "pqproof:system"]
            c.write_text(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.remove(os.path.join(out, "artifacts", "systems.json"))
        p = pathlib.Path(out, "receipt.json")
        r = json.loads(p.read_text(encoding="utf-8"))
        r.pop("systems")
        r["params"].pop("systems")
        r["artifacts"] = [a for a in r["artifacts"] if a["path"] != "artifacts/systems.json"]
        for a in r["artifacts"]:
            f = pathlib.Path(out, *a["path"].split("/"))
            a["bytes"], a["sha256"] = f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()
            for side in ("orig", "fixed"):
                if a["path"] == r["cbom"][side]["csv"]:
                    r["cbom"][side]["csv_sha256"] = a["sha256"]
        r["receipt_id"] = rc.compute_id(r)
        p.write_text(rc.dumps(r), encoding="utf-8")
        ok, why = rc.systems_record(out, r)
        self.assertFalse(ok)
        self.assertEqual(why, "pqproof:system in tables/cbom-fixed.cdx.json, pqproof:system in tables/cbom-orig.cdx.json "
                              "without the systems field")
        res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
        self.assertIn("without the systems field", res.stdout)

    def test_cyclonedx_trace_cannot_be_hidden(self):
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        r.pop("systems")
        r["params"].pop("systems")
        cdx_path = pathlib.Path(self.out, "tables", "cbom-fixed.cdx.json")
        keep = cdx_path.read_bytes()

        def no_props(doc):
            for c in doc["components"]:
                c["properties"] = [q for q in c.get("properties", []) if q["name"] != "pqproof:system"]
            return doc

        def nested(doc):
            doc = no_props(doc)
            for c in doc["components"]:
                for o in c["evidence"]["occurrences"]:
                    o.pop("additionalContext", None)
            doc["components"][0]["components"] = json.loads(keep)["components"]
            return doc

        cases = {"C1 bait component first": lambda doc: dict(doc, components=[{"properties": 1}] + doc["components"]),
                 "C2 property gone, context kept": no_props,
                 "C3 nested components": nested,
                 "not JSON": None}
        try:
            for name, edit in cases.items():
                with self.subTest(name):
                    cdx_path.write_bytes(b"{" if edit is None else json.dumps(edit(json.loads(keep)), ensure_ascii=False).encode("utf-8"))
                    ok, why = rc.systems_record(self.out, r)
                    self.assertFalse(ok)
                    self.assertIn("pqproof:system in tables/cbom-fixed.cdx.json", why)
        finally:
            cdx_path.write_bytes(keep)

    def test_cyclonedx_system_values_are_checked(self):
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        self.assertTrue(rc.systems_record(self.out, r)[0])
        cdx_path = pathlib.Path(self.out, "tables", "cbom-fixed.cdx.json")
        keep = cdx_path.read_text(encoding="utf-8")
        try:
            for name, text, want in (("context", keep.replace("; system=봉인 서비스", "; system=배포 도구", 1), "the definitions give"),
                                     ("property", keep.replace('"value": "봉인 서비스"', '"value": "배포 도구"', 1), "its occurrences give")):
                with self.subTest(name):
                    self.assertNotEqual(text, keep)
                    cdx_path.write_text(text, encoding="utf-8")
                    ok, why = rc.systems_record(self.out, r)
                    self.assertFalse(ok)
                    self.assertIn(want, why)
        finally:
            cdx_path.write_text(keep, encoding="utf-8")

    def run_tree(self, name, defs, add):
        base = tempfile.mkdtemp(dir=self.tmp)
        tree = os.path.join(base, "tree")
        shutil.copytree(CLASSIC, tree)
        add(tree)
        sys_file = os.path.join(base, "s.json")
        pathlib.Path(sys_file).write_text(json.dumps({"systems": defs}, ensure_ascii=False), encoding="utf-8")
        out = os.path.join(base, name)
        r, code, _ = prove.run(tree, tree, prove.Params({"SYSTEMS": sys_file, "RECON": "none"}), out, {}, quiet=True)
        self.assertNotEqual(code, 3)
        self.assertEqual([w for ok, w in rc.verify(out) if not ok], [])
        table = list(csv.reader(io.StringIO(pathlib.Path(out, "tables", "cbom-fixed.csv").read_text(encoding="utf-8-sig"))))
        return r, {row[0]: row[-1] for row in table[1:]}

    def test_keystore_aliases_belong_to_the_keystore_file(self):
        def add(tree):
            d = os.path.join(tree, "keys")
            os.makedirs(d)
            o = prove.default_openssl()
            subprocess.run([o, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(d, "k.pem"), "-out",
                            os.path.join(d, "c.pem"), "-days", "30", "-subj", "/CN=prod"], check=True, capture_output=True)
            subprocess.run([o, "pkcs12", "-export", "-in", os.path.join(d, "c.pem"), "-inkey", os.path.join(d, "k.pem"), "-name",
                            "prod-tls", "-out", os.path.join(d, "server.p12"), "-passout", "pass:changeit"], check=True, capture_output=True)
            os.remove(os.path.join(d, "k.pem"))
            os.remove(os.path.join(d, "c.pem"))

        for defs, want in (([{"name": "키", "paths": ["*prod*"]}], S.UNASSIGNED), ([{"name": "키", "paths": ["*.p12"]}], "키"),
                           ([{"name": "키", "paths": ["keys/server.p12"]}], "키")):
            with self.subTest(defs[0]["paths"]):
                r, rows = self.run_tree("ks", defs, add)
                ks = {loc: sys_ for loc, sys_ in rows.items() if loc.startswith("keys/server.p12#")}
                self.assertTrue(ks, rows)
                self.assertEqual(set(ks.values()), {want})
                self.assertEqual(r["systems"]["unmatched"] != [], want == S.UNASSIGNED)

    def test_folders_scan_py_masks_still_match(self):
        def add(tree):
            for folder in ("legacy app", "결제"):
                os.makedirs(os.path.join(tree, folder))
                shutil.copy(os.path.join(CLASSIC, "src", "main", "java", "demo", "sealer", "Sealer.java"), os.path.join(tree, folder))

        r, rows = self.run_tree("dirs", [{"name": "레거시", "paths": ["legacy app/**"]}, {"name": "결제", "paths": ["결제/**"]}], add)
        legacy = {sys_ for loc, sys_ in rows.items() if loc.startswith(("legacy app/", "legacy?app/"))}
        pay = {sys_ for loc, sys_ in rows.items() if loc.startswith(("결제/", "??/"))}
        self.assertTrue(any(loc.startswith("legacy?app/") for loc in rows), "scan.py rows are masked")
        self.assertEqual((legacy, pay), ({"레거시"}, {"결제"}))
        self.assertEqual(r["systems"]["unmatched"], [])

    def test_glob_work_is_capped(self):
        old = rc.MAX_GLOB_WORK
        rc.MAX_GLOB_WORK = 1
        try:
            ok, why = rc.systems_record(self.out, json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8")))
        finally:
            rc.MAX_GLOB_WORK = old
        self.assertFalse(ok)
        self.assertIn("more than --verify does", why)

    def test_unmatched_globs_must_follow_the_definitions(self):
        defs = {"systems": [{"name": "a", "paths": ["no/a/**", "no/b/**"]}, {"name": "b", "paths": ["no/c/**"]}]}
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "u")
        sys_file = os.path.join(os.path.dirname(out), "s.json")
        pathlib.Path(sys_file).write_text(json.dumps(defs), encoding="utf-8")
        prove.run(CLASSIC, CLASSIC, prove.Params({"SYSTEMS": sys_file, "RECON": "none"}), out, self.cache, quiet=True)
        base = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
        got = [x["value"] for x in base["systems"]["unmatched"]]
        self.assertEqual(got, ["no/a/**", "no/b/**", "no/c/**"])
        self.assertTrue(rc.systems_record(out, base)[0])
        u = base["systems"]["unmatched"]
        for name, items in (("duplicate", u + u[:1]), ("reordered", [u[1], u[0], u[2]]), ("other system", [dict(u[0], system="b")]),
                            ("300k repeats", u[:1] * 300_000)):
            with self.subTest(name):
                r = json.loads(json.dumps(base))
                r["systems"]["unmatched"] = items
                ok, why = rc.systems_record(out, r)
                self.assertFalse(ok)
                self.assertIn("in their order, each once", why)
        r = json.loads(json.dumps(base))
        r["systems"]["unmatched"] = u[1:]
        self.assertTrue(rc.systems_record(out, r)[0], "a deleted item is a known limit (no tree listing), see guide/systems.md")

    def test_a_large_run_leaves_the_systems_out_instead_of_failing_its_own_check(self):
        old = rc.MAX_GLOB_WORK
        rc.MAX_GLOB_WORK = 10
        try:
            out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "big")
            r, code, lines = prove.run(CLASSIC, CLASSIC, prove.Params({"SYSTEMS": self.sys_file, "RECON": "none"}), out, self.cache,
                                       quiet=True)
            res = rc.verify(out)
        finally:
            rc.MAX_GLOB_WORK = old
        self.assertEqual((code, [w for ok, w in res if not ok]), (self.plain_code, []))
        self.assertNotIn("systems", r)
        self.assertNotIn("systems", r["params"])
        self.assertTrue(any(re.search(r"\(3 x \d+ \+ \d+ \+ \d+\) = [\d,]+ > 10 ", x) and "모두 뺐다" in x for x in lines), lines[-20:])

    def test_odd_tls_records_fail_without_crashing(self):
        out, r, lines = self.tls_receipt()
        r["tls"]["targets"][0].update(hybrid="x", classical=None, both=["x"])
        html = rc.render_html(r)
        self.assertIn("꼴이 틀린 기록", html)
        r["receipt_id"] = rc.compute_id(r)
        pathlib.Path(out, "receipt.json").write_text(rc.dumps(r), encoding="utf-8")
        res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
        self.assertIn("FAIL receipt.json does not fit the schema", res.stdout)
        self.assertNotIn("Error:", res.stdout)

    def test_format_5_fields_are_refused_in_older_formats(self):
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(r["format_version"], 5)
        self.assertFalse([m for m in rc.version_problems(r) if "format" in m])
        old = dict(r, format_version=4)
        got = rc.version_problems(old)
        self.assertIn("params.systems is a field of format 5, but format_version is 4", got)
        self.assertIn("systems is a field of format 5, but format_version is 4", got)
        old["tls"] = dict(old["tls"], targets=[{"target": "a:1", "both": {}}], baseline=[{"target": "b:1", "both": {}}])
        for fv in (2, 3, 4):
            got = rc.version_problems(dict(old, format_version=fv))
            self.assertIn(f"tls.targets[].both is a field of format 5, but format_version is {fv}", got)
            self.assertIn(f"tls.baseline[].both is a field of format 5, but format_version is {fv}", got)
        old4 = dict(r, format_version=4, tls=dict(r["tls"], targets=[{"target": "a:1", "hybrid": {"ok": True, "verified_key": "ML-DSA-65"},
                                                                     "classical": {"ok": False, "chain_sig": "x"}}]))
        got = rc.version_problems(old4)
        self.assertIn("tls.targets[] handshake field verified_key is a field of format 5, but format_version is 4", got)
        self.assertIn("tls.targets[] handshake field chain_sig is a field of format 5, but format_version is 4", got)
        self.assertNotIn("tls.targets[] handshake field chain_key is a field of format 5, but format_version is 4", got)
        v1 = {k: v for k, v in old.items() if k not in ("format_version", "tool_version", "ruleset_version", "ruleset_sha256")}
        got = rc.version_problems(v1)
        self.assertIn("systems is a field of format 5, but format_version is 1", got)
        self.assertIn("tls.baseline[].both is a field of format 5, but format_version is 1", got)

    def test_odd_java_counts_are_a_failed_check(self):
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "java")
        shutil.copytree(self.out, out)
        p = pathlib.Path(out, "receipt.json")
        r = json.loads(p.read_text(encoding="utf-8"))
        r["java"]["fixed"]["listed"] = {"allowed": "bad"}
        r["receipt_id"] = rc.compute_id(r)
        p.write_text(rc.dumps(r), encoding="utf-8")
        res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
        self.assertIn("the record cannot be checked against itself (TypeError", res.stdout)


    def test_tls_table_without_targets_has_no_rows(self):
        r = json.loads(pathlib.Path(self.out, "receipt.json").read_text(encoding="utf-8"))
        listed = {a["path"]: a["sha256"] for a in r["artifacts"]}
        self.assertEqual(r["tls"]["targets"], [])
        self.assertTrue(rc.tls_table_record(self.out, r, listed)[0])
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "tls")
        shutil.copytree(self.out, out)
        tp = pathlib.Path(out, "tables", "tls.csv")
        tp.write_text(tp.read_text(encoding="utf-8") + "a:1,host,,,,,,,,,,예,,,,봉인 서비스\n", encoding="utf-8")
        ok, why = rc.tls_table_record(out, r, listed)
        self.assertFalse(ok)
        self.assertIn("1 rows, the receipt has 0 TLS targets", why)
        out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "notls")
        shutil.copytree(self.out, out)
        os.remove(os.path.join(out, "tables", "tls.csv"))
        p = pathlib.Path(out, "receipt.json")
        r2 = json.loads(p.read_text(encoding="utf-8"))
        r2["artifacts"] = [a for a in r2["artifacts"] if a["path"] != "tables/tls.csv"]
        r2["receipt_id"] = rc.compute_id(r2)
        p.write_text(rc.dumps(r2), encoding="utf-8")
        for name, draw in (("receipt.html", rc.render_html), ("deck.json", rc.render_deck), ("README.txt", rc.render_readme)):
            pathlib.Path(out, name).write_text(draw(r2), encoding="utf-8")
        res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 1, res.stdout[-2000:])
        self.assertEqual([x for x in res.stdout.splitlines() if x.startswith("FAIL")],
                         ["FAIL tables/tls.csv is not listed in artifacts (format 5 records the TLS table)"])

    def test_lone_surrogate_and_bad_date_are_failed_checks(self):
        def rewrite(edit, text):
            out = os.path.join(tempfile.mkdtemp(dir=self.tmp), "ev")
            shutil.copytree(self.out, out)
            p = pathlib.Path(out, "receipt.json")
            r = json.loads(p.read_text(encoding="utf-8"))
            edit(r)
            p.write_text(text(r), encoding="utf-8")
            return out

        def bad_date(r):
            r["started_at"] = "2026-02-30" + r["started_at"][10:]
            r["params"]["review_max_age_days"] = 30
            r["receipt_id"] = rc.compute_id(r)

        cases = {"lone surrogate": (rewrite(lambda r: r["params"].update(allow="a\ud800"),
                                            lambda r: json.dumps(r, indent=2, sort_keys=True) + "\n"), "lone surrogate"),
                 "no such date": (rewrite(bad_date, rc.dumps), "started_at '2026-02-30'")}
        copy = pathlib.Path(cases["no such date"][0], "artifacts", "allow-list.json")
        copy.write_text(json.dumps([dict(x, reviewed_by="kim", reviewed_at="2026-01-05") for x in json.loads(copy.read_text())]),
                        encoding="utf-8")
        for name, (out, want) in cases.items():
            with self.subTest(name):
                res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True, timeout=120)
                self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
                self.assertIn(want, res.stdout)

    def test_tampered_receipt_exits_1_not_4(self):
        tmp = tempfile.mkdtemp(dir=self.tmp)
        out = os.path.join(tmp, "copy")
        shutil.copytree(self.out, out)
        p = pathlib.Path(out, "receipt.json")
        r = json.loads(p.read_text(encoding="utf-8"))
        r["tls"].pop("targets")
        r.pop("allowlist")
        r["receipt_id"] = rc.compute_id(r)
        p.write_text(rc.dumps(r), encoding="utf-8")
        res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                             timeout=120)
        self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
        self.assertIn("FAIL receipt.json does not fit the schema", res.stdout)
        self.assertNotIn("Error:", res.stdout)



@unittest.skipUnless(shutil.which("bash") and prove.default_openssl() and os.access(str(T.host_binary()), os.X_OK),
                     "bash·openssl·tls_probe 바이너리 가운데 없는 것이 있다")
class LiveTls(unittest.TestCase):
    @staticmethod
    def write_rows(path, rows):
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows(rows)
        pathlib.Path(path).write_text("\ufeff" + buf.getvalue(), encoding="utf-8")

    """SYSTEMS 와 TLS 대상(같은 대상 두 번)을 127.0.0.1 시험 서버로 실제로 재고 prove.sh --verify 로 다시 본다. 스크립트로 도는
    receipt.py 는 pqlite/systems.py·tlsprobe.py 를 파일로 읽으므로, 이 파이썬들 모두에서 정상 증적이 종료 0 이어야 한다."""

    def test_check_with_systems_and_tls_verifies_on_each_python(self):
        pythons = [sys.executable] + [p for p in ("/usr/bin/python3", shutil.which("python3.14")) if p and os.access(p, os.X_OK)]
        with tempfile.TemporaryDirectory() as d:
            r = T.HostRunner(d)
            try:
                cert = os.path.join(d, "cert")
                os.makedirs(cert)
                self.assertEqual(r.run(["cert", "-hosts=localhost,127.0.0.1", cert])[0], 0)
                addr = r.ref_addr()
                r.start(T.serve_args(addr, T.REFERENCE_POSITIVE, os.path.join(cert, "cert.pem"), os.path.join(cert, "key.pem")))
                sys_file = os.path.join(d, "systems.json")
                pathlib.Path(sys_file).write_text(json.dumps({"systems": [{"name": "앞단", "paths": ["src/**"], "tls": [addr]}]},
                                                             ensure_ascii=False), encoding="utf-8")
                target = f"{addr}@localhost#{os.path.join(cert, 'ca.pem')}"
                pqc = str(PROOF / "examples" / "pqc")
                for py in dict.fromkeys(pythons):
                    with self.subTest(py):
                        out = os.path.join(d, f"out-{len(os.listdir(d))}")
                        env = ko_env(PYTHON=py, OUT=out, EXPECT="tls", SYSTEMS=sys_file, TLS_TARGETS=f"{target} {target}")
                        run = subprocess.run(["bash", str(PROOF / "prove.sh"), pqc, pqc], capture_output=True, text=True, env=env,
                                             timeout=600)
                        self.assertEqual(run.returncode, 0, run.stdout[-3000:] + run.stderr[-2000:])
                        self.assertIn("검증 증적 다시 확인: ok", run.stdout)
                        ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                                             env=dict(os.environ, PYTHON=py), timeout=300)
                        self.assertEqual(ver.returncode, 0, ver.stdout[-3000:] + ver.stderr[-2000:])
                        self.assertIn("ok   systems match", ver.stdout)
                        sy = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))["systems"]
                        self.assertEqual(sy["summary"][0]["tls"], [{"target": target, "state": "pass"}] * 2)
                rec = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
                listed = {a["path"]: a["sha256"] for a in rec["artifacts"]}
                self.assertEqual(rc.tls_table_record(out, rec, listed), (True, "tables/tls.csv matches tls.targets (2 targets)"))
                edited = os.path.join(d, "tls-edited")
                shutil.copytree(out, edited)
                tp = pathlib.Path(edited, "tables", "tls.csv")
                rows = list(csv.reader(io.StringIO(tp.read_text(encoding="utf-8-sig"))))
                for name, edit, want in (("protocol cell", lambda x: x[2].__setitem__(x[0].index("프로토콜"), "TLS 1.2"), "row 2"),
                                         ("rows swapped", lambda x: x.insert(1, x.pop(2)), "row 1"),
                                         ("row added", lambda x: x.append(list(x[1])), "7 rows")):
                    with self.subTest(name):
                        x = json.loads(json.dumps(rows))
                        edit(x)
                        self.write_rows(tp, x)
                        ok, why = rc.tls_table_record(edited, rec, listed)
                        self.assertFalse(ok)
                        self.assertIn(want, why)
                gone = os.path.join(d, "no-both")
                shutil.copytree(out, gone)
                rp = pathlib.Path(gone, "receipt.json")
                keep = rp.read_bytes()
                for name, edit in (("both deleted", lambda t: t.pop("both")), ("both null", lambda t: t.update(both=None)),
                                   ("hybrid null", lambda t: t.update(hybrid=None))):
                    for py in dict.fromkeys(pythons):
                        with self.subTest(name, python=py):
                            rec = json.loads(keep)
                            edit(rec["tls"]["targets"][0])
                            rec["receipt_id"] = rc.compute_id(rec)
                            rp.write_text(rc.dumps(rec), encoding="utf-8")
                            ver = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", gone], capture_output=True, text=True,
                                                 env=dict(os.environ, PYTHON=py), timeout=300)
                            self.assertEqual(ver.returncode, 1, ver.stdout[-3000:])
                            self.assertIn("format_version 5 needs tls.targets[].", ver.stdout)
            finally:
                r.stop()


class OldEvidence(unittest.TestCase):
    def test_csv_errors_in_old_evidence_are_a_failed_check(self):
        src = PROOF / "tests" / "golden" / "evidence" / "f4-v0.6.0"
        for name, payload in (("long cell", b'"' + b"x" * 140000 + b'"\n'), ("NUL byte", b"a,\x00b\n")):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                out = os.path.join(d, "ev")
                shutil.copytree(src, out)
                p = pathlib.Path(out, "tables", "cbom-fixed.csv")
                p.write_bytes(p.read_bytes() + payload)
                r = json.loads(pathlib.Path(out, "receipt.json").read_text(encoding="utf-8"))
                self.assertIsNone(rc.systems_record(out, r))
                res = subprocess.run(["bash", str(PROOF / "prove.sh"), "--verify", out], capture_output=True, text=True,
                                     timeout=120)
                self.assertEqual(res.returncode, 1, res.stdout[-2000:] + res.stderr[-2000:])
                self.assertIn("FAIL tables/cbom-fixed.csv: ", res.stdout)
                self.assertNotIn("Error:", res.stdout)


class SameAsElsewhere(unittest.TestCase):
    """pqlite/systems.py keeps its own copies of patterns that live in other files."""

    EVERY = "".join(map(chr, range(0x110000)))

    def test_control_matches_the_allowlist(self):
        self.assertEqual(S.CONTROL.findall(self.EVERY), al.CONTROL.findall(self.EVERY),
                         "pqlite/systems.py CONTROL and pqlite/allowlist.py CONTROL must match the same characters: change both ranges together")

    def test_scan_safe_is_the_path_safe_alphabet(self):
        self.assertEqual("".join(S.SCAN_SAFE.findall(self.EVERY)), "".join(scanmod.PATH_SAFE.findall(self.EVERY)),
                         "pqlite/systems.py SCAN_SAFE must accept exactly the characters of pqlite/scan.py PATH_SAFE: change both character classes together")

    def test_keystore_extensions_are_the_ones_cbom_scan_opens(self):
        text = (PROOF / "scan" / "cbom-scan.sh").read_text(encoding="utf-8")
        start = text.index("\nscan_keys() {")
        body = text[start:text.index("\n}\n", start)]
        find = re.search(r'find "\$ROOT" \$PRUNE -type f \\\(([^\n]*)\\\) -print[^\n]*\n[^\n]*scan_store', body)
        ours = re.fullmatch(r"\(\.\+\?\\\.\(\?:([\w|]+)\)\)#", S.KEYSTORE_LOC.pattern)
        self.assertTrue(find and ours, "scan/cbom-scan.sh scan_keys or pqlite/systems.py KEYSTORE_LOC changed shape: update this test to read the extensions")
        self.assertEqual(set(ours[1].split("|")), set(re.findall(r"-name '\*\.(\w+)'", find[1])),
                         "pqlite/systems.py KEYSTORE_LOC must list the keystore extensions that scan/cbom-scan.sh scan_keys passes to scan_store: "
                         "change both lists together")

    def test_hostport_is_the_address_part_of_tls_targets(self):
        samples = ["127.0.0.1:8443", "API.Example.com:443", "[::1]:8443", "::1:443", "a_b-c.d:65535", "h:1", "h:123456", "h:", ":443",
                   "h:44a", "h :443", "hôst:443", "h/x:443", "h:443@name", "h:443#tofu", "h:443 ", ""]
        for s in samples:
            with self.subTest(addr=s):
                m = prove.TARGET.fullmatch(s)
                self.assertEqual(bool(S.HOSTPORT.fullmatch(s)), bool(m and m["addr"] == s),
                                 "pqlite/systems.py HOSTPORT must accept the same addresses as the addr group of prove.py TARGET: change both patterns together")


if __name__ == "__main__":
    unittest.main()
