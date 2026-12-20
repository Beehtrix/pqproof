"""화면 글 언어(--lang en|ko, PQPROOF_LANG, pqlite/console.py): 고르는 규칙과 우선순위, 사용자 값과 도구 문구 가르기, 옮기지 못한
줄은 통째로 한국어, examples/·변이 사례·golden 증적의 영어 줄에 도구 한국어가 없는지, 언어가 결과 폴더를 바꾸지 않는지(같은 바이트·
같은 receipt_id), 기본(한국어) 화면이 언어 옵션 전 판과 같은지(tests/console_ko.py, tests/fixtures/console-ko.json).
변이 사례의 도구 글은 tests/mutations/console-texts.json 에 모아 두었다(변이 시험 실행기가 사례마다 같은 검사를 살아 있는 증적으로도
한다). 다시 모으기: run_mutations.py --work <폴더> --keep 뒤 python3 tests/test_console.py harvest <폴더>."""
import ast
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
sys.path.insert(0, str(PROOF / "tests"))
import console_ko  # noqa: E402
import prove  # noqa: E402
from pqlite import console as con  # noqa: E402
from pqlite import impl  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqproof import cli  # noqa: E402

CLASSIC = str(PROOF / "examples" / "classic")
PQC = str(PROOF / "examples" / "pqc")
TEXTS = PROOF / "tests" / "mutations" / "console-texts.json"
KO_SCREENS = PROOF / "tests" / "fixtures" / "console-ko.json"
HAS_TOOLS = bool(shutil.which("bash") and prove.default_openssl())


def tool_hangul(text, keep, paths=()):
    """사용자 값(keep)을 가리고 경로(paths: 저장소·임시 폴더, 한글 이름 폴더에 받았을 수 있다)를 지운 뒤 남은 한글.
    빈 글이면 그 줄에 도구 한국어가 없다."""
    for path in sorted({x for p in paths for x in (p, os.path.realpath(p))}, key=len, reverse=True):
        text = text.replace(path, "")
    masked, _ = con._mask(text, keep)
    return "".join(con.HANGUL.findall(masked))


def fixed_date(folder):
    """시각을 고정해 찍는 date 대역을 folder 에 만들고 그 폴더를 돌려준다. residue.sh·cbom-scan.sh 가 결과 파일 머리에 벽시계 시각을
    적어, 두 실행이 초 경계를 넘으면 언어와 상관없이 receipt_id 가 갈린다(규칙 묶음 파일이라 스크립트는 고치지 않는다)."""
    real = shutil.which("date") or "/bin/date"
    path = os.path.join(folder, "date")
    with open(path, "w", encoding="utf-8") as f:  # BSD date takes -r SECONDS, GNU date takes -d @SECONDS
        f.write(f'#!/bin/sh\n"{real}" -u -r 1767225600 "$@" 2>/dev/null || exec "{real}" -u -d @1767225600 "$@"\n')
    os.chmod(path, 0o755)
    return folder


class Choose(unittest.TestCase):
    def test_default_env_and_flag(self):
        self.assertEqual(con.choose(None, None), "ko")
        self.assertEqual(con.choose(None, ""), "ko")
        self.assertEqual(con.choose(None, "en"), "en")
        self.assertEqual(con.choose("ko", "en"), "ko")
        self.assertEqual(con.choose("en", "ko"), "en")
        self.assertEqual(con.choose("ko", "EN"), "ko")  # when --lang is given the env value is not validated
        for cli_v, env_v in (("fr", None), ("", "en"), (None, "english"), ("EN", None), (" en", None), ("Ko", None),
                             (None, "EN"), (None, " en "), (None, "ko\n"), (None, " ")):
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

    def test_locale(self):
        for name, want in (("ko_KR.UTF-8", "ko"), ("ko", "ko"), ("ko_KR.eucKR", "ko"), ("en_US.UTF-8", "en"), ("ja_JP.UTF-8", "en"),
                           ("de_DE@euro", "en"), ("kok_IN", "en"), ("C.UTF-8", "ko"), ("C", "ko"), ("POSIX", "ko"), ("", "ko"),
                           (None, "ko"), ("ko-KR", "ko"), ("KO_KR.UTF-8", "ko"), ("c.utf-8", "ko"), (" ko_KR.UTF-8 ", "ko"),
                           ("en-US", "en")):
            self.assertEqual(con.choose(None, None, name), want, name)
            self.assertEqual(con.choose(None, "", name), want, name)
        self.assertEqual(con.locale_name({"LC_ALL": "en_US.UTF-8", "LC_MESSAGES": "ko_KR.UTF-8", "LANG": "ko_KR.UTF-8"}), "en_US.UTF-8")
        self.assertEqual(con.locale_name({"LC_ALL": "", "LC_MESSAGES": "en_GB.UTF-8", "LANG": "ko_KR.UTF-8"}), "en_GB.UTF-8")
        self.assertEqual(con.locale_name({"LC_ALL": "C.UTF-8", "LANG": "en_US.UTF-8"}), "C.UTF-8")
        self.assertEqual(con.locale_name({"LANG": "ko_KR.UTF-8", "LC_CTYPE": "en_US.UTF-8"}), "ko_KR.UTF-8")
        self.assertEqual(con.locale_name({}), "")
        self.assertEqual(con.locale_name({"LC_ALL": " ", "LANG": "ko_KR.UTF-8"}), "ko_KR.UTF-8")

    def test_flag_and_env_beat_the_locale(self):
        self.assertEqual(con.choose(None, "ko", "en_US.UTF-8"), "ko")
        self.assertEqual(con.choose(None, "en", "C.UTF-8"), "en")
        self.assertEqual(con.choose("ko", "en", "en_US.UTF-8"), "ko")
        self.assertEqual(con.choose("en", None, "ko_KR.UTF-8"), "en")
        for cli_v, env_v in (("EN", None), (None, "EN"), (None, " ko")):  # a locale never stands in for a bad value
            with self.assertRaises(con.LangError):
                con.choose(cli_v, env_v, "en_US.UTF-8")

    def test_params(self):
        self.assertEqual(prove.Params({}).lang, "ko")
        self.assertEqual(prove.Params({"PQPROOF_LANG": "en"}).lang, "en")
        self.assertEqual(prove.Params({"PQPROOF_LANG": "en"}, lang="ko").lang, "ko")
        self.assertEqual(prove.Params({"LANG": "ko_KR.UTF-8"}).lang, "ko")
        self.assertEqual(prove.Params({"LANG": "en_US.UTF-8"}).lang, "en")
        self.assertEqual(prove.Params({"LANG": "C.UTF-8"}).lang, "ko")
        self.assertEqual(prove.Params({"LANG": "ko_KR.UTF-8", "LC_ALL": "en_US.UTF-8"}).lang, "en")
        self.assertEqual(prove.Params({"LANG": "en_US.UTF-8", "LC_ALL": "C.UTF-8"}).lang, "ko")
        self.assertEqual(prove.Params({"LANG": "en_US.UTF-8", "PQPROOF_LANG": "ko"}).lang, "ko")
        self.assertEqual(prove.Params({"LANG": "en_US.UTF-8"}, lang="ko").lang, "ko")
        self.assertEqual(prove.Params({"LANG": "ko_KR.UTF-8"}, lang="en").lang, "en")
        with self.assertRaises(prove.UsageError):
            prove.Params({"PQPROOF_LANG": "jp"})
        with self.assertRaises(prove.UsageError):
            prove.Params({}, lang="jp")

    def test_locale_reaches_the_screen_through_pqproof(self):
        # pqproof copies its environment to prove.py (cli.child_env), so the locale picks the screen there too.
        code = "import sys; sys.path.insert(0, sys.argv[1]); from pqproof import cli; sys.exit(cli.main(sys.argv[2:]))"
        src = os.path.dirname(os.path.dirname(os.path.abspath(cli.__file__)))
        base = {"PATH": os.environ.get("PATH", ""), "PQPROOF_HOME": cli.tool_root()}
        cases = (({"LANG": "en_US.UTF-8"}, "question sheet items"), ({"LANG": "ko_KR.UTF-8"}, "문제지"),
                 ({"LANG": "C.UTF-8"}, "문제지"), ({}, "문제지"), ({"LANG": "ko_KR.UTF-8", "LC_ALL": "en_US.UTF-8"}, "question sheet items"),
                 ({"LANG": "en_US.UTF-8", "PQPROOF_LANG": "ko"}, "문제지"))
        with tempfile.TemporaryDirectory() as d:
            for i, (extra, want) in enumerate(cases):
                with self.subTest(env=extra):
                    out = os.path.join(d, f"sheet-{i}.json")
                    r = subprocess.run([sys.executable, "-I", "-c", code, src, "impl", "prompt", "-o", out], capture_output=True,
                                       text=True, env=dict(base, **extra), timeout=120)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertIn(want, r.stderr)

    def test_bad_value_is_a_usage_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(prove.main(["--lang", "xx", CLASSIC, PQC]), 2)
            self.assertEqual(prove.main(["--lang", "EN", "--check", PQC]), 2)
            self.assertEqual(prove.main([CLASSIC, PQC, "--lang"]), 2)
            with mock.patch.dict(os.environ, {"PQPROOF_LANG": "de"}):
                self.assertEqual(prove.main(["--check", PQC]), 2)
        self.assertIn("--lang", err.getvalue())

    def test_missing_value_in_pqproof(self):
        with self.assertRaises(ValueError):
            cli.split_lang(["check", "x", "--lang"])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["check", PQC, "--lang"]), 2)
        self.assertIn("--lang needs en or ko", err.getvalue())

    @unittest.skipUnless(shutil.which("bash"), "bash 없음")
    def test_prove_sh_passes_lang(self):
        env = {k: v for k, v in os.environ.items() if k != "PQPROOF_LANG"}
        for args in (["--lang", "xx", CLASSIC, PQC], ["--check", PQC, "--lang=xx"], [CLASSIC, PQC, "--lang"],
                     ["--check", PQC, "--lang", "EN"]):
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
        self.assertEqual(ko, json.loads(KO_SCREENS.read_text(encoding="utf-8"))["env-warnings"].splitlines()[1:])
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
        path = "허용 목록 없음/a.py"
        c = {"id": "a-cbom", "status": "fail", "actual": f"막는 위치 1곳(원본 1): {path}:1 · 허용 0 · 주석·테스트 0 · 확인 0"}
        line = con.check_line(c, "en", con.keep_values([path]))
        self.assertEqual(line, "[a-cbom] 실패  " + c["actual"])
        self.assertNotIn("no allowlist", line)

    def test_file_named_like_a_whole_tool_phrase(self):
        cases = [({"id": "b-tls", "status": "na", "actual": "TLS 서버·클라이언트 신호 0"}, ["TLS 서버·클라이언트 신호 0"]),
                 ({"id": "b-weakening", "status": "pass", "actual": "deny 0 · 본 파일 5"}, ["deny 0 · 본 파일 5"]),
                 ({"id": "c-classic", "status": "na", "actual": "residue를 못 돌림"}, ["residue를 못 돌림"]),
                 ({"id": "a-cbom", "status": "pass", "actual": "막는 위치 0곳(원본 13) · 허용 0 · 주석·테스트 0 · 확인 0 · PQ/PQ 하이브리드 2곳"},
                  ["PQ/PQ 하이브리드 2곳"])]
        for c, names in cases:
            keep = con.keep_values(names)
            self.assertTrue(keep, names)
            ko = f"[{c['id']}] {con.STATUS_KO[c['status']]}  {c['actual']}"
            self.assertEqual(con.check_line(c, "en", keep), ko)
            self.assertIsNotNone(con.en(c["actual"]), c["actual"])

    def test_control_characters_match_the_allowlist(self):
        from pqlite import allowlist as al
        every = "".join(map(chr, range(0x110000)))
        self.assertEqual(con.CONTROL.findall(every), al.CONTROL.findall(every),
                         "pqlite/console.py CONTROL 은 pqlite/allowlist.py CONTROL 과 같은 글자를 잡아야 한다")

    def test_hangul_matches_sarif(self):
        from pqproof import sarif
        every = "".join(map(chr, range(0x110000)))
        self.assertEqual(con.HANGUL.findall(every), sarif.HANGUL.findall(every),
                         "pqlite/console.py HANGUL and src/pqproof/sarif.py HANGUL must match the same characters: change both ranges together")

    def test_long_text_stays_korean(self):
        self.assertEqual(con.en("deny 0 · 본 파일 5"), "deny 0 · files read 5")
        long = "deny 0 · 본 파일 " + "1" * con.MAX_TEXT
        self.assertIsNone(con.en(long))
        self.assertEqual(con.check_line({"id": "b-weakening", "status": "pass", "actual": long}, "en"), "[b-weakening] 통과  " + long)

    def test_untranslated_phrase_keeps_the_whole_line_korean(self):
        c = {"id": "a-cbom", "status": "fail", "actual": "막는 위치 1곳(원본 1) · 처음 보는 문구 3"}
        self.assertIsNone(con.en(c["actual"]))
        self.assertEqual(con.check_line(c, "en"), "[a-cbom] 실패  막는 위치 1곳(원본 1) · 처음 보는 문구 3")
        self.assertEqual(con.line("한국어 줄", None), "한국어 줄")

    def test_unknown_hangul_path_falls_back(self):
        c = {"id": "a-cbom", "status": "fail", "actual": "막는 위치 1곳(원본 1): 모르는/a.py:1 · 허용 0 · 주석·테스트 0 · 확인 0"}
        self.assertEqual(con.check_line(c, "en"), "[a-cbom] 실패  " + c["actual"])

    def test_korean_default_is_the_receipt_text(self):
        c = {"id": "r-allow", "status": "na", "actual": "허용 목록 없음"}
        self.assertEqual(con.check_line(c, "ko"), "[r-allow] 해당 없음  허용 목록 없음")
        self.assertEqual(con.check_line(c, "en"), "[r-allow] not applicable  no allowlist")

    def test_placeholder_characters_in_a_file_name(self):
        # U+E000/U+E001 are the placeholder delimiters and can occur in received file names: no error, no wrong
        # path, the line stays Korean.
        for name in ("src/a\ue0000\ue001.java", "src/a\ue0009\ue001.java", "src/\ue001x.java"):
            act = f"막는 위치 2곳(원본 2): {name}:3, src/레거시/키.java:5 · 허용 0 · 주석·테스트 0 · 확인 0"
            c = {"id": "a-cbom", "status": "fail", "actual": act}
            self.assertIsNone(con.en(act, con.keep_values(["src/레거시/키.java", name])))
            self.assertEqual(con.check_line(c, "en", con.keep_values(["src/레거시/키.java"])), "[a-cbom] 실패  " + act)

    def test_free_text_fields_do_not_hide_tool_words(self):
        for why in ("확인", "검토 필요", "해당 없음", "테스트", "원본"):
            r = {"allowlist": {"entries": [{"where": "src/한글/키.java:16", "why": why, "what": why, "reviewed_by": why, "kind": "legacy"}]},
                 "checks": [{"id": "a-cbom", "status": "fail", "actual": "막는 위치 1곳(원본 13): src/한글/키.java:16 · 허용 0 · 주석·테스트 0 · "
                             "확인 0 · 검토 필요 1(허용 목록의 쓰기 경로: src/한글/키.java:16)"},
                            {"id": "c-expect", "status": "na", "actual": "해당 없음"},
                            {"id": "r-allow", "status": "review", "actual": "허용 항목 1건 중 사람 확인 전 1건: #1 src/한글/키.java:16"}]}
            keep = con.keep_values(con.receipt_values(r))
            self.assertEqual(con.untranslated(r), [], why)
            for c in r["checks"]:
                line = con.check_line(c, "en", keep)
                self.assertEqual(tool_hangul(line, keep), "", f"{why}: {line}")
        self.assertEqual(con.keep_values(["확인", "원본 13", "검토 필요"]), [])
        self.assertEqual(con.keep_values(["허용 목록 없음/a.py"]), ["허용 목록 없음/a.py"])

    def test_user_values_inside_tool_phrases(self):
        from pqlite import allowlist as al
        cases = [
            ("허용 무효 #3 없는/파일.java:3: 파일 없음: 없는/파일.java", ["없는/파일.java:3"],
             "allowlist entry invalid #3 없는/파일.java:3: no such file: 없는/파일.java"),
            ("#5 모르는 칸 메모, 비고 은 읽지 않는다(guide/allowlist.md)", [], "#5 unknown fields 메모, 비고 are not read (guide/allowlist.md)"),
            ("목록 맨 위의 모르는 칸 설명 은 읽지 않는다(guide/allowlist.md)", [], "unknown top-level fields 설명 are not read (guide/allowlist.md)"),
            ("#1 expires_at 이 YYYY-MM-DD 날짜가 아니다('내년'): 만료를 보지 않는다", [],
             "#1 expires_at is not a YYYY-MM-DD date ('내년'): expiry is not checked"),
            (f"#2 kind '옛것' 은 정해 둔 낱말이 아니다({', '.join(al.KINDS)})", [],
             f"#2 kind '옛것' is not one of the known kinds ({', '.join(al.KINDS)})"),
            ("/srv/앱/데이터 → 데이터/**", [], "/srv/앱/데이터 → 데이터/**"),
            ("/srv/data: 앱 폴더(모름) 밖이라 뺄 것 없음", [], "/srv/data: outside the app folder (unknown), nothing to exclude"),
            ("/srv/데이터: 앱 폴더(/srv/앱) 밖이라 뺄 것 없음", [], "/srv/데이터: outside the app folder (/srv/앱), nothing to exclude"),
            ("EXCLUDE /srv/자료: 앱 폴더 밖이거나 앱 루트를 몰라 뺄 것 없음(상대 글롭으로 준다)", [],
             "EXCLUDE /srv/자료: outside the app folder, or the app root is unknown, so nothing is excluded (give a relative glob)"),
            ("허용 무효 #1 my dir/a.py:1-999: 범위 밖 줄: my dir/a.py:1-999 (파일 3줄)", [],
             "allowlist entry invalid #1 my dir/a.py:1-999: lines out of range: my dir/a.py:1-999 (the file has 3 lines)"),
            ("공통 파일 6/6 · 원본 막는 위치 13 · 원본 공개키 code 17 · TLS 실측 대상 0 · 건너뛴 폴더 1곳에 코드 파일 2개(빌드 산출물·받아 둔 의존성·"
             "가상 환경으로 보고 검사하지 않음, scan/skip-dirs): 프론트/node_modules/ 2개", [],
             "common files 6/6 · original blocking locations 13 · original public-key code 17 · TLS targets measured 0 · 2 code files in 1 "
             "skipped folder (read as build output, vendored dependencies or virtual environments and not scanned, scan/skip-dirs): "
             "프론트/node_modules/ 2 files"),
            ("smaug-t/modet 미판정: 문제지에 없는 문항 id 1개: 없는문항/한글#9 · haetae/mode2 미판정: 문제지에 없는 문항 id 1개: 없는문항/한글#9", [],
             "smaug-t/modet undecided: item ids not on the question sheet 1: 없는문항/한글#9 · haetae/mode2 undecided: item ids not on the "
             "question sheet 1: 없는문항/한글#9"),
            ("PQ_VERIFY=/opt/검증/pq-verify 가 실행 파일이 아니다(pq-verify 를 돌리지 못함)", [],
             "PQ_VERIFY=/opt/검증/pq-verify is not an executable file (pq-verify did not run)"),
            ("키교환.so ML-KEM-768: pq-verify 2.19.0, VERIFIED, 검사 9/9, 범위 완전(KEM 필수 단계 9개 모두 돎)", [],
             "키교환.so ML-KEM-768: pq-verify 2.19.0, VERIFIED, checks 9/9, full scope (all 9 required KEM stages ran)"),
        ]
        for ko, values, want in cases:
            self.assertEqual(con.en(ko, con.keep_values(values)), want, ko)

    def test_skipped_lines_are_parsed(self):
        from pqlite import rules
        for why in ("", "트리 밖", "건너뛴 폴더"):
            for z in (False, True):
                line = rules.link_text({"path": "앱/링크", "target": "../밖", "why": why, "zip": z})
                m = con.SKIPPED.match(line)
                self.assertEqual((m["link"], m["target"]) if m else None, ("앱/링크", "../밖"),
                                 f"pqlite/console.py SKIPPED must read the link lines pqlite/rules.py link_text writes: {line!r}")
        tmp = tempfile.mkdtemp(prefix="pqproof-skipped-")
        self.addCleanup(shutil.rmtree, tmp, True)
        t = pathlib.Path(tmp, "tree")
        (t / "앱").mkdir(parents=True)
        (t / "dist").mkdir()
        (t / "앱" / "키.java").write_text("class A {}\n", encoding="utf-8")
        (t / "앱" / "큰파일.java").write_text("// " + "a" * 100 + "\n", encoding="utf-8")
        (t / "dist" / "묶음.js").write_text("x = 1\n", encoding="utf-8")
        os.symlink("/etc/hosts", t / "밖링크")
        os.symlink("dist/묶음.js", t / "안링크")
        info = prove.prepare_input(str(t), os.path.join(tmp, "out"), "fixed", max_bytes=50)[0]
        got = []
        for line in info["skipped"] + info["oversize"]:
            m = con.SKIPPED.match(line)
            self.assertIsNotNone(m, f"pqlite/console.py SKIPPED must read the folder, link and oversize lines prove.prepare_input writes: {line!r}")
            got += [g for g in m.groups() if g]
        self.assertEqual(sorted(got), sorted(["dist", "밖링크", "/etc/hosts", "안링크", "dist/묶음.js", "앱/큰파일.java"]))

    def test_user_values_are_cut_at_a_length_in_cuts(self):
        found = []
        for f in [*(PROOF / "pqlite").glob("*.py"), PROOF / "prove.py"]:
            for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                if not (isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Slice) and n.slice.lower is None
                        and n.slice.step is None and isinstance(n.slice.upper, ast.Constant)):
                    continue
                v = n.value
                if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "sub" and len(v.args) == 2:
                    v = v.args[1]
                if isinstance(v, ast.Subscript) and isinstance(v.slice, ast.Constant) and v.slice.value in ("where", "target"):
                    found.append((f.name, n.lineno, n.slice.upper.value))
        self.assertGreaterEqual(len(found), 9, found)
        self.assertEqual([x for x in found if x[2] not in con.CUTS], [],
                         "a user value cut at a length missing from pqlite/console.py CUTS is not masked: add the length to CUTS")

    def test_oversize_entry_is_parsed(self):
        r = {"inputs": {"fixed": {"oversize": ["src/큰파일.java (2,000,000바이트)"]}}}
        act = ("공통 파일 6/6 · 원본 막는 위치 13 · 원본 공개키 code 17 · TLS 실측 대상 0 · 크기 한도(1,048,576바이트)를 넘어 scan.py·약화·허용 검사가 "
               "건너뛴 코드·설정 파일 1개(cbom-scan.sh·residue.sh 는 읽음, MAX_FILE_MIB 로 한도를 올린다): src/큰파일.java (2,000,000바이트)")
        out = con.en(act, con.keep_values(con.receipt_values(r)))
        self.assertTrue(out.endswith(": src/큰파일.java (2,000,000 bytes)"), out)

    def test_tls_probe_version_unknown(self):
        from pqlite import tlsprobe
        self.assertIn("the tls_probe binary is version unknown and this tool needs", con.en(tlsprobe.version_problem(None)))

    def test_english_polish(self):
        self.assertEqual(con.en("#1 a.py:3: 1일 뒤(2026-12-04) 만료"), "#1 a.py:3: expires in 1 day (2026-12-04)")
        self.assertEqual(con.en("#1 a.py:3: 0일 뒤(2026-12-04) 만료"), "#1 a.py:3: expires today (2026-12-04)")
        self.assertEqual(con.en("aimer/192f 미판정: 레코드 1건뿐(100건 필요). 있는 1건은 3.0 와 일치"),
                         "aimer/192f undecided: only 1 record (100 needed); it matches 3.0")
        self.assertIn("PQC below NIST level 3: 0", con.en("공개키 code 0(원본 17) · 보안레벨 3 미만 0 · 레거시 쓰기 0"))

    def test_container_mode_setup_error(self):
        # This phrase must be translated before the generic ' fail: ' status rule (pqlite/tlsprobe.py
        # ContainerRunner._inspect, prove.tls_runs).
        self.assertEqual(con.en("TLS 실측을 믿을 수 없음: 컨테이너 모드 준비 실패: docker inspect web 실패: Error: No such object: web"),
                         "the TLS measurement cannot be trusted: container mode setup failed: docker inspect web failed: Error: No such object: web")

    @unittest.skipUnless(shutil.which("false"), "false 없음")
    def test_container_mode_setup_error_from_tlsprobe(self):
        from pqlite import tlsprobe
        with tempfile.TemporaryDirectory() as d, self.assertRaises(RuntimeError) as cm:
            tlsprobe.ContainerRunner(d, "web", docker="false")  # false stands in for docker: always fails with empty stderr
        text = f"TLS 실측을 믿을 수 없음: 컨테이너 모드 준비 실패: {str(cm.exception).strip()[:300]}"
        self.assertEqual(con.en(text), "the TLS measurement cannot be trusted: container mode setup failed: docker inspect web failed:")


class TlsNames(unittest.TestCase):
    def test_handshake_names_match_the_probe_and_the_english_screen(self):
        from pqlite import tlsprobe as tp
        trust = {"hybrid": "system", "classical": "ca-file", "both": "tofu"}
        bad = {k: tp.Handshake(ok=False, group=None, protocol=None, error=tp.VERIFY_FAILED + "x509: unknown authority", client="openssl",
                               trust=v) for k, v in trust.items()}
        why = tp.target_verdict(bad["hybrid"], bad["classical"], both=bad["both"])[1]
        self.assertEqual(set(rc.HANDSHAKE_NAME), set(rc.TLS_RESULT["properties"]))
        self.assertEqual(len(why), len(trust), why)
        for key, (ko, en) in rc.HANDSHAKE_NAME.items():
            line = f"{tp.UNVERIFIED_WHY}({ko}, trust={trust[key]}): {bad[key].error}"
            self.assertIn(line, why, f"pqlite/tlsprobe.py names the {key} handshake differently from pqlite/receipt.py HANDSHAKE_NAME")
            self.assertIn(f"({en}, ", con.en(line) or "",
                          "pqlite/console.py must turn the pqlite/receipt.py HANDSHAKE_NAME Korean name into its English name")


class ImplTexts(unittest.TestCase):
    """구현 검증 actual 의 갈래(pqlite/impl.py 의 답안·.rsp·보고서 오류, 자기 점검)를 영어로 다 옮기는지. 변이 사례에 없는 갈래다."""
    TEXTS = [
        "답안 JSON 을 읽을 수 없다: 답안: JSON 이 아니다(문법 오류. 위치는 python3 -m json.tool 로 본다)",
        "답안 JSON 을 읽을 수 없다: 답안: UTF-8 BOM 으로 시작한다",
        "답안 JSON 을 읽을 수 없다: 답안: UTF-8 이 아니다(위치 12)",
        "답안 JSON 을 읽을 수 없다: 답안: 키 'answers' 가 두 번 있다",
        "답안 JSON 을 읽을 수 없다: 답안: NaN 는 JSON 숫자가 아니다",
        "답안 JSON 을 읽을 수 없다: 답안: 숫자가 5,000자로 상한 4300자를 넘는다",
        "답안 JSON 을 읽을 수 없다: 답안: 값이 너무 깊게 겹쳐 있다(파이썬 재귀 한도)",
        "implementation 은 500자 이하 글이거나 null 이어야 한다",
        "implementation 에 인쇄할 수 없는 글자(줄바꿈·제어 문자·양방향 제어)가 있다",
        "답 smaug-t/modet@1.1.1#0:decaps: 객체가 아니다",
        "답 smaug-t/modet@1.1.1#0:decaps: ok 는 true 나 false 여야 한다",
        "답 smaug-t/modet@1.1.1#0:decaps: ss 가 짝수 자리 16진수가 아니다",
        "답 smaug-t/modet@1.1.1#0:decaps: 모르는 칸 '메모'",
        "답안에 모르는 칸이 있다: 메모, note 외 3개",
        "모르는 파라미터 '없는판', x 외 2개(문제지는 pqproof impl prompt 가 낸 정식 이름을 쓴다)",
        "haetae/mode2 검토 필요: 1.2.0 와 옛 판 1.1.2 모두 일치: 이 답안으로는 판을 가를 수 없다(derand 문항 결과를 함께 내거나 .rsp 를 낸다)",
        "smaug-t/mode1 실패: 맞는 판 없음(1.2.0 100/100, 1.1.1 0/100), 첫 불일치 1.2.0: 레코드 101건(참조 100건)",
        ".rsp 를 읽을 수 없다: 7행: 레코드가 상한 10,000건을 넘는다(참조 KAT 는 100건)",
        ".rsp 를 읽을 수 없다: 3행: count 는 10진 정수여야 한다: 'x1'",
        ".rsp 를 읽을 수 없다: 3행: pk 가 16진수가 아니다: 'zz'",
        ".rsp 를 읽을 수 없다: 3행: pk 의 16진수 자릿수가 홀수다(3자)",
        ".rsp 를 읽을 수 없다: 3행: count 가 30자리로 상한 20자리를 넘는다",
        ".rsp 를 읽을 수 없다: 3행: 키 이름이 아니다: '1x'",
        ".rsp 에 ASCII 밖의 글자가 있다",
        "자기 점검 실패: smaug-t/modet: 받아 줄 판 1.2.0 의 정답 답안이 통과하지 않았다(실패: 맞는 판 없음(1.2.0 문항 9/10))",
        "자기 점검 실패: smaug-t/modet: 한 바이트 바꾼 답안이 실패하지 않았다(통과: 1.2.0 일치(문항 10/10))",
        "lib.so ML-KEM-768: pq-verify 2.19.0, VERIFIED 지만 검사 범위가 완전하지 않다(돌지 않은 KEM 필수 단계: edgeEk, edgeDk), 검사 7/7",
        "pq-verify 보고서: JSON 이 아니다(문법 오류. 위치는 python3 -m json.tool 로 본다)",
    ]

    USER = ["메모", "없는판"]

    def test_impl_texts(self):
        for ko in self.TEXTS:
            out = con.en(ko)
            self.assertIsNotNone(out, ko)
            self.assertEqual(tool_hangul(out, con.keep_values(self.USER)), "", out)

    def test_versions_line_with_a_record_count(self):
        res = {"param": "smaug-t/mode1", "versions": [
            {"version": "1.2.0", "accepted": True, "records": "100/100", "ok": 100, "checked": 101, "first_mismatch": "레코드 101건(참조 100건)"},
            {"version": "1.1.1", "accepted": False, "records": "0/100", "ok": 0, "checked": 100, "first_mismatch": "count 0 pk"}]}
        self.assertEqual(prove.impl_versions_line(res, "en"),
                         "  smaug-t/mode1: 1.2.0 (accepted) 100/100 first mismatch records 101 (reference 100) · 1.1.1 0/100 first mismatch count 0 pk")
        self.assertEqual(prove.impl_versions_line(res, "ko"),
                         "  smaug-t/mode1: 1.2.0(받아 줌) 100/100 첫 불일치 레코드 101건(참조 100건) · 1.1.1 0/100 첫 불일치 count 0 pk")
        res["versions"][1]["first_mismatch"] = "처음 보는 문구"
        self.assertEqual(prove.impl_versions_line(res, "en"), prove.impl_versions_line(res, "ko"))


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
        shutil.rmtree(cls.tmp, ignore_errors=True)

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
                self.assertEqual(tool_hangul(text, (), (str(PROOF), self.tmp)), "", text)
                self.assertIn(f"VERDICT={verdict.upper()}", text)
                self.assertRegex(text, r"\nchecks 8: pass [0-9]")
                for c in r["checks"]:
                    self.assertIn(f"[{c['id']}] {con.STATUS_EN[c['status']]}  ", text)

    def test_file_named_like_a_tool_phrase_in_the_tree(self):
        fixed = os.path.join(tempfile.mkdtemp(dir=self.tmp), "pqc")
        shutil.copytree(PQC, fixed)
        pathlib.Path(fixed, "TLS 서버·클라이언트 신호 0").write_text("x=1\n", encoding="utf-8")
        r, _, text = self.screen(CLASSIC, fixed, {"PQPROOF_LANG": "en"})
        self.assertEqual(r["verdict"], "pass")
        lines = text.splitlines()
        self.assertIn("[b-tls] 해당 없음  TLS 서버·클라이언트 신호 0", lines)
        self.assertNotIn("[b-tls] not applicable  TLS 서버·클라이언트 신호 0", lines)
        for c in r["checks"]:
            if c["id"] != "b-tls":
                self.assertIn(f"[{c['id']}] {con.STATUS_EN[c['status']]}  ", text)

    def test_korean_default_prints_the_receipt_text(self):
        r, _, text = self.screen(CLASSIC, CLASSIC, {})
        for c in r["checks"]:
            self.assertIn(f"\n[{c['id']}] {rc.STATUS_KO[c['status']]}  {c['actual']}\n", text)

    def test_korean_screens_match_the_version_before_the_option(self):
        # Korean screens must match the fixture recorded before --lang existed, even with PQPROOF_LANG=en set.
        want = json.loads(KO_SCREENS.read_text(encoding="utf-8"))
        with mock.patch.dict(os.environ, {"PQPROOF_LANG": "en"}):
            os.environ.pop("PQPROOF_ENTRY", None)
            got = console_ko.screens(prove, str(PROOF), tempfile.mkdtemp(dir=self.tmp), self.cache)
        self.assertEqual(sorted(got), sorted(want))
        for name in want:
            self.assertEqual(got[name].splitlines(), want[name].splitlines(), name)

    def test_result_folder_is_the_same_in_both_languages(self):
        for orig, fixed, mode in ((CLASSIC, PQC, "pair"), (PQC, PQC, "check")):
            with self.subTest(mode=mode):
                self.same_folder(orig, fixed, mode)

    def same_folder(self, orig, fixed, mode):
        base = tempfile.mkdtemp(dir=self.tmp)
        out = os.path.join(base, "out")
        recs = {}
        stub = fixed_date(tempfile.mkdtemp(dir=self.tmp))
        with mock.patch.object(prove, "now", return_value=1767225600.0), \
                mock.patch.dict(os.environ, {"PATH": stub + os.pathsep + os.environ.get("PATH", "")}):
            for lang in ("ko", "en"):
                recs[lang], _, _ = self.screen(orig, fixed, {"PQPROOF_LANG": lang}, mode, out=out)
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
        self.assertEqual(tool_hangul(o.getvalue(), (), (str(PROOF), self.tmp)), "")

    @unittest.skipUnless(shutil.which("bash"), "bash 없음")
    def test_sarif_lang_before_the_command(self):
        base = tempfile.mkdtemp(dir=self.tmp)
        out = os.path.join(base, "out")
        self.screen(CLASSIC, CLASSIC, {}, out=out)
        env = {k: v for k, v in os.environ.items() if k != "PQPROOF_LANG"}
        files = {}
        for name, args in (("before", ["--lang", "ko", "sarif", out]), ("after", ["sarif", out, "--lang", "ko"]),
                           ("default", ["sarif", out])):
            dst = os.path.join(base, name + ".sarif")
            r = subprocess.run(["bash", str(PROOF / "prove.sh")] + args + ["-o", dst], capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            files[name] = pathlib.Path(dst).read_bytes()
        self.assertEqual(files["before"], files["after"])
        self.assertNotEqual(files["before"], files["default"])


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
            paths = (str(PROOF), d)
        text = "\n".join(lines)
        self.assertEqual(code, 0)
        self.assertEqual(tool_hangul(text, (), paths), "", text)
        self.assertIn("haetae/mode2 version sources (scan/kat-kpqc.json): matched 1.1.2", text)
        self.assertIn("[i-kpqc] needs review  ", text)
        self.assertIn("[i-kpqc] 검토 필요  ", "\n".join(lines_ko))

    def test_pq_verify_not_run(self):
        # English says not run instead of 'exit None'; the Korean screen keeps its pre-option text on purpose.
        with tempfile.TemporaryDirectory() as d:
            lib = os.path.join(d, "lib.so")
            pathlib.Path(lib).write_bytes(b"\0")
            env = {"PQ_VERIFY": os.path.join(d, "no-such")}
            arg = f"--audit-kem '{lib}' ML-KEM-768"
            _, code, en = prove.impl_judge(None, [], prove.Params(dict(env, PQPROOF_LANG="en"), mode="impl"), os.path.join(d, "en"),
                                           quiet=True, pq_verify=arg)
            _, _, ko = prove.impl_judge(None, [], prove.Params(env, mode="impl"), os.path.join(d, "ko"), quiet=True, pq_verify=arg)
        self.assertEqual(code, 3)
        self.assertIn(" · not run · no report", "\n".join(en))
        self.assertNotIn("exit None", "\n".join(en))
        self.assertIn(" · 종료 None · 보고서 없음", "\n".join(ko))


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
            rows.append({"case": case, "where": where, "text": text.replace(os.path.abspath(work), "<work>"),
                         "values": [v.replace(os.path.abspath(work), "<work>") for v in keep if v in text]})
    TEXTS.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} texts from {len({x['case'] for x in rows})} cases -> {TEXTS}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["harvest"] and len(sys.argv) == 3:
        harvest(sys.argv[2])
    elif sys.argv[1:] == ["ko-screens"]:
        with tempfile.TemporaryDirectory() as tmp:
            KO_SCREENS.write_text(json.dumps(console_ko.screens(prove, str(PROOF), tmp), ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                                  encoding="utf-8")
        print(f"-> {KO_SCREENS}")
    else:
        unittest.main()
