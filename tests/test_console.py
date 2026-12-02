"""화면 글 언어(--lang en|ko, PQPROOF_LANG, pqlite/console.py): 고르는 규칙과 우선순위, 사용자 값과 도구 문구 가르기, 옮기지 못한
줄은 통째로 한국어, examples/·변이 사례·golden 증적의 영어 줄에 도구 한국어가 없는지, 언어가 결과 폴더를 바꾸지 않는지(같은 바이트·
같은 receipt_id), 기본(한국어) 화면이 증적 글을 그대로 찍는지.
변이 사례의 도구 글은 tests/mutations/console-texts.json 에 모아 두었다(변이 시험 실행기가 사례마다 같은 검사를 살아 있는 증적으로도
한다). 다시 모으기: run_mutations.py --work <폴더> --keep 뒤 python3 tests/test_console.py harvest <폴더>."""
import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
sys.path.insert(0, str(PROOF / "src"))
import prove  # noqa: E402
from pqlite import console as con  # noqa: E402
from pqlite import impl  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqproof import cli  # noqa: E402

CLASSIC = str(PROOF / "examples" / "classic")
PQC = str(PROOF / "examples" / "pqc")
TEXTS = PROOF / "tests" / "mutations" / "console-texts.json"
HAS_TOOLS = bool(shutil.which("bash") and prove.default_openssl())


def tool_hangul(text, keep):
    """사용자 값(keep)을 가린 뒤 남은 한글. 빈 글이면 그 줄에 도구 한국어가 없다."""
    masked, _ = con._mask(text, keep)
    return "".join(con.HANGUL.findall(masked))


class Choose(unittest.TestCase):
    def test_default_env_and_flag(self):
        self.assertEqual(con.choose(None, None), "ko")
        self.assertEqual(con.choose(None, ""), "ko")
        self.assertEqual(con.choose(None, " EN "), "en")
        self.assertEqual(con.choose("ko", "en"), "ko")  # --lang 이 이긴다
        self.assertEqual(con.choose("en", "ko"), "en")
        for cli_v, env_v in (("fr", None), ("", "en"), (None, "english")):
            with self.assertRaises(con.LangError):
                con.choose(cli_v, env_v)

    def test_split_arg(self):
        self.assertEqual(con.split_arg(["a", "--lang", "en", "b"]), ("en", ["a", "b"]))
        self.assertEqual(con.split_arg(["--lang=ko", "a"]), ("ko", ["a"]))
        self.assertEqual(con.split_arg(["a", "b"]), (None, ["a", "b"]))
        self.assertEqual(con.split_arg(["--lang", "ko", "--lang", "en"]), ("en", []))
        with self.assertRaises(con.LangError):
            con.split_arg(["a", "--lang"])
        self.assertEqual(cli.split_lang(["check", "--lang", "en", "x"]), (["--lang", "en"], ["check", "x"]))
        self.assertEqual(cli.split_lang(["--lang=ko", "a", "b"]), (["--lang=ko"], ["a", "b"]))

    def test_params(self):
        self.assertEqual(prove.Params({}).lang, "ko")
        self.assertEqual(prove.Params({"PQPROOF_LANG": "en"}).lang, "en")
        self.assertEqual(prove.Params({"PQPROOF_LANG": "en"}, lang="ko").lang, "ko")
        with self.assertRaises(prove.UsageError):
            prove.Params({"PQPROOF_LANG": "jp"})
        with self.assertRaises(prove.UsageError):
            prove.Params({}, lang="jp")

    def test_bad_value_is_a_usage_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(prove.main(["--lang", "xx", CLASSIC, PQC]), 2)
            self.assertEqual(prove.main([CLASSIC, PQC, "--lang"]), 2)
            with mock.patch.dict(os.environ, {"PQPROOF_LANG": "de"}):
                self.assertEqual(prove.main(["--check", PQC]), 2)
        self.assertIn("--lang", err.getvalue())

    @unittest.skipUnless(shutil.which("bash"), "bash 없음")
    def test_prove_sh_passes_lang(self):
        env = {k: v for k, v in os.environ.items() if k != "PQPROOF_LANG"}
        for args in (["--lang", "xx", CLASSIC, PQC], ["--check", PQC, "--lang=xx"], [CLASSIC, PQC, "--lang"]):
            r = subprocess.run(["bash", str(PROOF / "prove.sh")] + args, capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("--lang", r.stderr)

    def test_status_words_match_the_receipt(self):
        for k, v in rc.STATUS_KO.items():
            self.assertEqual(con.STATUS_KO[k], v)
        for k, v in rc.STATUS_EN.items():
            self.assertEqual(con.STATUS_EN[k], v)

    def test_env_warnings_in_english(self):
        env = {"REQUIRE_REVEIW": "1", "PQPROOF_OUT": "x"}
        ko, en = prove.env_warnings(env), prove.env_warnings(env, "en")
        self.assertEqual(len(ko), len(en))
        self.assertEqual([tool_hangul(w, ()) for w in en], ["", ""])
        self.assertIn("Did you mean REQUIRE_REVIEW?", en[1])


class UserValues(unittest.TestCase):
    """사용자 값(경로·허용 목록 칸)의 한글은 옮기지 않고, 표에 없는 도구 문구가 있으면 그 줄을 통째로 한국어로 둔다."""

    def test_hangul_path_is_kept(self):
        path = "src/한글 폴더/키.java"
        c = {"id": "a-cbom", "status": "fail", "actual": f"막는 위치 1곳(원본 13): {path}:3 · 허용 0 · 주석·테스트 0 · 확인 0"}
        line = con.check_line(c, "en", con.keep_values([path]))
        self.assertEqual(line, f"[a-cbom] fail  blocking locations 1 (original 13): {path}:3 · allowed 0 · comment or test 0 · check 0")

    def test_user_value_that_looks_like_a_tool_phrase(self):
        path = "허용 목록 없음/a.py"  # 도구 문구와 같은 글자가 사용자 값 안에 있어도 옮기지 않는다
        c = {"id": "a-cbom", "status": "fail", "actual": f"막는 위치 1곳(원본 1): {path}:1 · 허용 0 · 주석·테스트 0 · 확인 0"}
        line = con.check_line(c, "en", con.keep_values([path]))
        self.assertIn(f"(original 1): {path}:1 · allowed 0", line)
        self.assertNotIn("no allowlist", line)
        self.assertEqual(tool_hangul(line, con.keep_values([path])), "")

    def test_untranslated_phrase_keeps_the_whole_line_korean(self):
        c = {"id": "a-cbom", "status": "fail", "actual": "막는 위치 1곳(원본 1) · 처음 보는 문구 3"}
        self.assertIsNone(con.en(c["actual"]))
        self.assertEqual(con.check_line(c, "en"), "[a-cbom] 실패  막는 위치 1곳(원본 1) · 처음 보는 문구 3")
        self.assertEqual(con.line("한국어 줄", None), "한국어 줄")

    def test_unknown_hangul_path_falls_back(self):
        # 사용자 값으로 알려 주지 않은 한글 경로는 도구 문구와 가를 수 없어 줄 전체를 한국어로 둔다(섞어 찍지 않는다)
        c = {"id": "a-cbom", "status": "fail", "actual": "막는 위치 1곳(원본 1): 모르는/a.py:1 · 허용 0 · 주석·테스트 0 · 확인 0"}
        self.assertEqual(con.check_line(c, "en"), "[a-cbom] 실패  " + c["actual"])

    def test_korean_default_is_the_receipt_text(self):
        c = {"id": "r-allow", "status": "na", "actual": "허용 목록 없음"}
        self.assertEqual(con.check_line(c, "ko"), "[r-allow] 해당 없음  허용 목록 없음")
        self.assertEqual(con.check_line(c, "en"), "[r-allow] not applicable  no allowlist")


class Coverage(unittest.TestCase):
    """영어 화면이 옮길 도구 글(검사 actual, 약화 deny·review, 허용 목록 경고, 제외 메모)을 다 옮기는지."""

    def test_golden_evidence(self):
        receipts = sorted((PROOF / "tests" / "golden" / "evidence").glob("*/receipt.json"))
        self.assertGreaterEqual(len(receipts), 10)
        for p in receipts:
            r = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(con.untranslated(r), [], p.parent.name)
            keep = con.keep_values(con.receipt_values(r))
            for c in r["checks"]:
                self.assertEqual(tool_hangul(con.check_line(c, "en", keep), keep), "", f"{p.parent.name} {c['id']}")

    def test_mutation_cases(self):
        rows = json.loads(TEXTS.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(rows), 100)
        for x in rows:
            keep = con.keep_values(x["values"])
            out = con.en(x["text"], keep)
            self.assertIsNotNone(out, f"{x['case']} {x['where']}: {x['text']}")
            self.assertEqual(tool_hangul(out, keep), "", f"{x['case']} {x['where']}: {out}")


@unittest.skipUnless(HAS_TOOLS, "bash 또는 openssl 없음")
class Runs(unittest.TestCase):
    """examples/ 를 두 언어로 돌린다: 영어 화면(설정·진행·검사·요약 줄)에 한글이 없고, 결과 폴더는 같은 바이트다."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-console-")
        cls.cache = {}
        prove.run(CLASSIC, PQC, prove.Params({"ALLOW": "none", "RECON": "none"}), os.path.join(cls.tmp, "warm"), cls.cache, quiet=True)
        prove.run(CLASSIC, CLASSIC, prove.Params({"ALLOW": "none", "RECON": "none"}), os.path.join(cls.tmp, "warm2"), cls.cache,
                  quiet=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)  # setUpClass 가 만든 자기 폴더만

    def screen(self, orig, fixed, env, mode="pair", out=None):
        """prove.run 을 화면 출력과 함께 돌려 (증적, 종료 코드, 표준 출력 + 표준 오류)."""
        o, e = io.StringIO(), io.StringIO()
        out = out or tempfile.mkdtemp(dir=self.tmp) + "/out"
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            r, code, _ = prove.run(orig, fixed, prove.Params(dict({"ALLOW": "none", "RECON": "none"}, **env), mode=mode), out, self.cache)
        return r, code, e.getvalue() + o.getvalue()

    def test_english_screen_has_no_korean(self):
        for orig, fixed, mode, verdict in ((CLASSIC, PQC, "pair", "pass"), (CLASSIC, CLASSIC, "pair", "fail"),
                                           (PQC, PQC, "check", "pass")):
            with self.subTest(orig=os.path.basename(orig), fixed=os.path.basename(fixed), mode=mode):
                r, _, text = self.screen(orig, fixed, {"PQPROOF_LANG": "en"}, mode)
                self.assertEqual(r["verdict"], verdict)
                self.assertEqual(tool_hangul(text, ()), "", text)
                self.assertIn(f"VERDICT={verdict.upper()}", text)
                self.assertRegex(text, r"\nchecks 8: pass [0-9]")
                for c in r["checks"]:
                    self.assertIn(f"[{c['id']}] {con.STATUS_EN[c['status']]}  ", text)

    def test_korean_default_prints_the_receipt_text(self):
        r, _, text = self.screen(CLASSIC, CLASSIC, {})
        for c in r["checks"]:
            self.assertIn(f"\n[{c['id']}] {rc.STATUS_KO[c['status']]}  {c['actual']}\n", text)
        self.assertIn("pqproof: 설정: EXPECT=kem,sig", text)
        self.assertIn("\n다음 할 일:\n", text)
        _, _, text_ko = self.screen(CLASSIC, CLASSIC, {"PQPROOF_LANG": "ko"})

        def steady(t):
            """실행마다 다른 줄(시각·걸린 시간·출력 폴더·receipt_id)을 뺀 화면."""
            return [x for x in t.splitlines()
                    if not x.startswith(("== PQ-Proof", "VERDICT=", "pqproof: [", "pqproof: 설정", "출력:", "  다시 확인:"))]
        self.assertEqual(steady(text), steady(text_ko))

    def test_result_folder_is_the_same_in_both_languages(self):
        base = tempfile.mkdtemp(dir=self.tmp)
        out = os.path.join(base, "out")
        recs = {}
        with mock.patch.object(prove, "now", return_value=1767225600.0):
            for lang in ("ko", "en"):
                recs[lang], _, _ = self.screen(CLASSIC, PQC, {"PQPROOF_LANG": lang}, out=out)
                os.rename(out, os.path.join(base, lang))
        self.assertEqual(recs["ko"]["receipt_id"], recs["en"]["receipt_id"])
        files = {}
        for lang in ("ko", "en"):
            root = os.path.join(base, lang)
            files[lang] = {os.path.relpath(os.path.join(d, n), root): pathlib.Path(d, n).read_bytes()
                           for d, _, names in os.walk(root) for n in names}
        self.assertEqual(sorted(files["ko"]), sorted(files["en"]))
        for rel in files["ko"]:
            self.assertEqual(files["ko"][rel], files["en"][rel], rel)
        self.assertNotIn("lang", json.loads(files["ko"]["receipt.json"])["params"])

    def test_inventory_in_english(self):
        o = io.StringIO()
        with contextlib.redirect_stdout(o):
            prove.inventory(CLASSIC, prove.Params({"PQPROOF_LANG": "en"}), os.path.join(tempfile.mkdtemp(dir=self.tmp), "inv"))
        self.assertIn("inventory (not a verdict)", o.getvalue())
        self.assertEqual(tool_hangul(o.getvalue(), ()), "")


class Impl(unittest.TestCase):
    def test_impl_judge_in_english(self):
        man = impl.load_manifest()
        key = impl.build_key(man, ["smaug-t/modet", "haetae/mode2"])
        with tempfile.TemporaryDirectory() as d:
            ans = os.path.join(d, "answers.json")
            pathlib.Path(ans).write_text(impl.dumps(impl.example_answers(key, {"smaug-t/modet": "1.2.0", "haetae/mode2": "1.1.2"})),
                                         encoding="utf-8")
            r, code, lines = prove.impl_judge(ans, [], prove.Params({"PQPROOF_LANG": "en"}, mode="impl"), os.path.join(d, "en"),
                                              quiet=True)
            _, _, lines_ko = prove.impl_judge(ans, [], prove.Params({}, mode="impl"), os.path.join(d, "ko"), quiet=True)
        text = "\n".join(lines)
        self.assertEqual(code, 0)
        self.assertEqual(tool_hangul(text, ()), "", text)
        self.assertIn("haetae/mode2 version sources (scan/kat-kpqc.json): matched 1.1.2", text)
        self.assertIn("[i-kpqc] needs review  ", text)
        self.assertIn("[i-kpqc] 검토 필요  ", "\n".join(lines_ko))


def harvest(work):
    """변이 시험 실행기의 작업 폴더(--work --keep)에서 사례마다 콘솔이 옮길 도구 글과 그 글에 든 사용자 값을 모은다."""
    rows, seen = [], set()
    for case in sorted(os.listdir(work)):
        p = os.path.join(work, case, "out", "receipt.json")
        if not os.path.isfile(p):
            continue
        r = json.loads(pathlib.Path(p).read_text(encoding="utf-8"))
        keep = con.keep_values(con.receipt_values(r))
        for where, text in con.receipt_texts(r):
            if text in seen:
                continue
            seen.add(text)
            # 사례 폴더 경로(작업 폴더 이름, 사람마다 다르다)는 자리 이름으로 바꿔 둔다
            rows.append({"case": case, "where": where, "text": text.replace(os.path.abspath(work), "<work>"),
                         "values": [v.replace(os.path.abspath(work), "<work>") for v in keep if v in text]})
    TEXTS.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} texts from {len({x['case'] for x in rows})} cases -> {TEXTS}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["harvest"] and len(sys.argv) == 3:
        harvest(sys.argv[2])
    else:
        unittest.main()
