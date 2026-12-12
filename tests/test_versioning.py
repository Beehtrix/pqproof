"""버전 관리: 도구 버전 한 곳, 규칙 묶음 해시 고정, 증적 형식 2 칸(tool_version·ruleset_version·ruleset_sha256·format_version),
판정 고정 기록(golden)이 지금 규칙 묶음과 맞는지, 판정 옆 '검증 호출 제거' 표시가 형식 2에만 붙는지,
버전 정책(tests/version_policy.py: 판정이 바뀌는 릴리스는 PATCH 가 아니다, CHANGELOG 항목마다 판정 영향 줄)."""
import contextlib
import copy
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
import version_policy as VP  # noqa: E402
from pqlite import receipt as R  # noqa: E402
from pqlite import version as V  # noqa: E402

EXAMPLES = PROOF / "examples"


def rewrite(d, change):
    """증적 폴더의 receipt.json 을 고치고 receipt_id 를 다시 계산해 쓴다(위조 흉내)."""
    p = pathlib.Path(d, "receipt.json")
    r = json.loads(p.read_text(encoding="utf-8"))
    change(r)
    r["receipt_id"] = R.compute_id(r)
    p.write_text(json.dumps(r, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


class SingleVersion(unittest.TestCase):
    def test_one_place(self):
        # 저장소: src/pqproof/__init__.py 와 pyproject(dynamic). 설치본: pqproof/_tool 바로 위 __init__.py(휠에 pyproject 는 없다)
        src = PROOF / "src" / "pqproof" / "__init__.py"
        init_path = src if src.is_file() else PROOF.parent / "__init__.py"
        init = init_path.read_text(encoding="utf-8")
        want = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)[1]
        self.assertEqual(V.tool_version(), want)
        self.assertRegex(want, r"^[0-9]+\.[0-9]+\.[0-9]+(\.dev[0-9]+)?$")  # 릴리스 X.Y.Z 또는 다음 판 개발 판 X.Y.Z.devN
        if src.is_file():
            py = (PROOF / "pyproject.toml").read_text(encoding="utf-8")
            self.assertIn('dynamic = ["version"]', py)
            self.assertIn('path = "src/pqproof/__init__.py"', py)
            self.assertNotRegex(py, r'(?m)^version\s*=')  # 버전 숫자를 pyproject 에 따로 적지 않는다
        else:
            self.assertEqual(PROOF.name, "_tool")

    def test_prove_sh_version(self):
        out = subprocess.run(["bash", str(PROOF / "prove.sh"), "--version"], capture_output=True, text=True,
                             env=dict(os.environ, PYTHON=sys.executable)).stdout.strip()
        self.assertEqual(out, V.describe())
        self.assertIn(f"pqproof {V.tool_version()}", out)

    def test_sarif_file_run_uses_the_same_version(self):
        # prove.sh sarif 와 action.yml 은 sarif.py 를 파일로(-I) 돌린다. 그때도 driver.version 이 __version__ 이어야 한다.
        # 옆 __init__.py 만 바꾼 사본으로도 돌려, 손으로 적은 대체값이 다시 생기면 이 시험이 잡는다
        sarif = PROOF / "src" / "pqproof" / "sarif.py"
        if not sarif.is_file():
            sarif = PROOF.parent / "sarif.py"  # 설치본: pqproof/_tool 바로 위
        ev = PROOF / "tests" / "golden" / "evidence" / "f2-v0.1.0"
        tmp = tempfile.mkdtemp(prefix="pqproof-sarifver-")
        try:
            for init, want, sem in ((None, V.tool_version(), V.tool_version().replace(".dev", "-dev.")),
                                    ('__version__ = "9.8.7"\n', "9.8.7", "9.8.7"),
                                    ('__version__ = "9.8.7.dev2"\n', "9.8.7.dev2", "9.8.7-dev.2")):  # semanticVersion 은 SemVer 꼴
                with self.subTest(want=want):
                    script = sarif
                    if init:
                        d = pathlib.Path(tmp, "copy-" + want)
                        d.mkdir()
                        shutil.copy(sarif, d / "sarif.py")
                        (d / "__init__.py").write_text(init, encoding="utf-8")
                        script = d / "sarif.py"
                    out = pathlib.Path(tmp, f"{want}.sarif")
                    run = subprocess.run([sys.executable, "-I", "-B", str(script), str(ev), "-o", str(out)],
                                         capture_output=True, text=True)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    driver = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["tool"]["driver"]
                    self.assertEqual((driver["version"], driver["semanticVersion"]), (want, sem))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)  # 이 시험이 만든 자기 폴더만

    def test_changelog_has_this_version(self):
        log = (PROOF / "CHANGELOG.md").read_text(encoding="utf-8")
        rel, dev = VP.release_of(V.tool_version())
        self.assertRegex(log, r"(?m)^## \[Unreleased\]" if dev else rf"(?m)^## \[{re.escape(rel)}\]")
        current, _ = V.ruleset_history()
        self.assertIn(f"ruleset {current}", log)


class RulesetPin(unittest.TestCase):
    def test_rule_files_match_the_recorded_ruleset(self):
        current, history = V.ruleset_history()
        self.assertIn(current, history)
        got = V.current_ruleset_sha256()
        entry = V.ruleset_entries()[1][current]
        free = (entry.get("comment_free") or {}).get("sha256")
        if free and free == V.current_comment_free()["sha256"]:
            hint = "Only comments changed: run python3 -I -B pqlite/version.py --alias, which records this hash as an alias of ruleset " + current
        else:
            hint = ("A rule changed. Add a new ruleset name with this hash (python3 -I -B pqlite/version.py --ruleset-json) to scan/ruleset.json, "
                    "make it current, rewrite tests/golden/verdicts.json if verdicts moved, and add a CHANGELOG entry (CONTRIBUTING.md, Changing a rule)")
        self.assertIn(got, V.ruleset_hashes()[current], f"{hint}: {got}")
        every = [h for hs in V.ruleset_hashes().values() for h in hs]
        self.assertEqual(len(set(every)), len(every), "two ruleset names (or aliases) share a hash")

    def test_the_current_ruleset_records_its_comment_free_hash(self):
        # 규칙 묶음 5부터: 주석을 뺀 해시가 있어야 주석만 고친 판을 별칭으로 받을 수 있다
        current, entries = V.ruleset_entries()
        if int(current.split("+")[0]) < 5:
            self.skipTest("ruleset before 5")
        self.assertEqual(entries[current]["comment_free"], V.current_comment_free(),
                         "scan/ruleset.json comment_free of the current ruleset differs from the rule files without comments: "
                         "a rule changed, so add a new ruleset name (CONTRIBUTING.md, Changing a rule)")


class CommentFreeHash(unittest.TestCase):
    """규칙 묶음 해시에서 주석을 뺀다(규칙 묶음 5부터). 빼는 것이 정말 주석뿐인지 본다: 파이썬은 AST 가 같고, 셸은 뺀 줄이 맨 위 수준이다."""

    def test_python_rule_files_keep_their_code(self):
        import ast
        for p, _ in V.RULESET_FILES:
            if p.endswith(".py"):
                with self.subTest(file=p):
                    src = (PROOF / p).read_text(encoding="utf-8")
                    free = V.comment_free_text(str(PROOF / p)).decode("utf-8")
                    self.assertEqual(ast.dump(ast.parse(free)), ast.dump(ast.parse(src)), "comment removal changed the code")
                    left = [t for t in tokenize.generate_tokens(io.StringIO(free).readline) if t.type == tokenize.COMMENT]
                    self.assertEqual(left, [], "a comment is still in the hashed text")

    @unittest.skipUnless(shutil.which("bash"), "bash 없음")
    def test_shell_lines_left_out_are_top_level(self):
        # 뺀 줄을 '}' 로 바꾸면 bash -n 이 실패해야 한다: 맨 위 수준(명령 자리)이라는 뜻이다. 따옴표·heredoc 안이면 그냥 글이라 통과한다
        for p, _ in V.RULESET_FILES:
            if not p.endswith(".sh"):
                continue
            text = (PROOF / p).read_text(encoding="utf-8")
            lines = text.split("\n")
            with tempfile.TemporaryDirectory() as d:
                probe = os.path.join(d, "x.sh")
                for row in V.shell_comment_lines(text):
                    with self.subTest(file=p, line=row):
                        self.assertTrue(not lines[row - 1].strip() or lines[row - 1].lstrip().startswith("#"))
                        changed = lines[:row - 1] + ["}"] + lines[row:]
                        with open(probe, "w", encoding="utf-8") as f:
                            f.write("\n".join(changed))
                        r = subprocess.run(["bash", "-n", probe], capture_output=True)
                        self.assertNotEqual(r.returncode, 0, f"{p}:{row} is not at the top level, so it must stay in the hash")

    def test_small_cases(self):
        with tempfile.TemporaryDirectory() as d:
            def free(name, text):
                f = os.path.join(d, name)
                with open(f, "w", encoding="utf-8") as fh:
                    fh.write(text)
                return V.comment_free_text(f).decode("utf-8")
            self.assertEqual(free("a.py", 'x = "#1"  # note\n\n# only\ny = """a\n\n# b"""\n'), 'x = "#1"\ny = """a\n\n# b"""')
            sh = "#!/bin/bash\n# top\nA='x\n# in quotes\n'\ncat <<'EOF'\n# in heredoc\nEOF\nf() {\n  # in function\n  echo $# ${x#y}  # trailing stays\n}\n"
            self.assertEqual(free("b.sh", sh), "#!/bin/bash\nA='x\n# in quotes\n'\ncat <<'EOF'\n# in heredoc\nEOF\nf() {\n  echo $# ${x#y}  # trailing stays\n}")
            self.assertEqual(free("c.ere", "# note\n\n/(test)/\n/src/main/\n"), "/(test)/\n/src/main/")
            self.assertEqual(free("d.json", '{"a": 1}\n'), '{"a": 1}\n')

    def test_alias_only_for_comment_changes(self):
        with tempfile.TemporaryDirectory() as d:
            for p, _ in V.RULESET_FILES:
                src, dst = PROOF / p, os.path.join(d, *p.split("/"))
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                (shutil.copytree if src.is_dir() else shutil.copyfile)(src, dst)
            rs = os.path.join(d, "ruleset.json")
            with open(rs, "w", encoding="utf-8") as f:
                json.dump({"current": "9", "versions": {"9": {"sha256": V.current_ruleset_sha256(d), "since": "9.0.0", "verdict_impact": "no",
                                                              "files": V.current_ruleset_files(d), "comment_free": V.current_comment_free(d)}}}, f)
            rules_py = os.path.join(d, "pqlite", "rules.py")
            with open(rules_py, "a", encoding="utf-8") as f:
                f.write("# a new comment\n")
            code, msg = V.add_alias(d, rs)
            self.assertEqual(code, 0, msg)
            self.assertEqual(V.ruleset_label(V.current_ruleset_sha256(d), rs), "9")
            with open(rules_py, "a", encoding="utf-8") as f:
                f.write("NEW_CONSTANT = 1\n")
            code, msg = V.add_alias(d, rs)
            self.assertEqual(code, 1)
            self.assertIn("pqlite/rules.py", msg)
            self.assertEqual(V.ruleset_label(V.current_ruleset_sha256(d), rs), "9+modified")

    def test_golden_verdicts_follow_the_current_ruleset(self):
        gold = json.loads((PROOF / "tests" / "golden" / "verdicts.json").read_text(encoding="utf-8"))["runs"]
        spec = json.loads((PROOF / "tests" / "mutations" / "mutations.json").read_text(encoding="utf-8"))["mutations"]
        trees = {m["id"] for m in spec if m["kind"] == "tree"}
        self.assertEqual(set(gold), trees, "tests/golden/verdicts.json and the tree cases in mutations.json differ")
        current, _ = V.ruleset_history()
        self.assertEqual({g["ruleset_version"] for g in gold.values()}, {current},
                         "golden verdicts were written under another ruleset: rerun run_mutations.py --write-golden")

    def test_each_ruleset_uses_its_own_files(self):
        # 묶음 1은 여섯 파일로 해시했다. 옛 증적(1, 1+modified)은 그 목록으로 다시 계산한다
        current, _ = V.ruleset_history()
        self.assertEqual(len(V.ruleset_paths("1")), 6)
        self.assertNotIn("pqlite/rules.py", V.ruleset_paths("1"))
        self.assertEqual(V.ruleset_paths("1+modified"), V.ruleset_paths("1"))
        self.assertEqual(V.ruleset_paths(current), sorted(p for p, _ in V.RULESET_FILES))
        self.assertEqual(V.ruleset_paths("99"), sorted(p for p, _ in V.RULESET_FILES))
        tools = [{"name": V.TOOL_NAMES[f["path"]], "sha256": f["sha256"]} for f in V.ruleset_entries()[1]["1"]["files"]]
        self.assertEqual(V.ruleset_from_tools(tools, "1"), V.ruleset_history()[1]["1"])

    def test_label(self):
        current, history = V.ruleset_history()
        self.assertEqual(V.ruleset_label(history[current]), current)
        self.assertEqual(V.ruleset_label("0" * 64), f"{current}+modified")


class FormatTwo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-ver-")
        cls.out = os.path.join(cls.tmp, "cp")
        env = {"EXPECT": "kem,sig", "ALLOW": "none", "RECON": "none"}
        cls.r, cls.code, cls.lines = prove.run(str(EXAMPLES / "classic"), str(EXAMPLES / "pqc"), prove.Params(env), cls.out,
                                               quiet=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)  # setUpClass 가 만든 자기 폴더만

    def copy(self, name):
        d = os.path.join(self.tmp, name)
        shutil.copytree(self.out, d)
        return d

    def fails(self, d):
        return "\n".join(w for ok, w in R.verify(d) if not ok)

    def test_fields_and_verify(self):
        r = self.r
        self.assertEqual(self.code, 0)
        self.assertEqual(r["format_version"], V.FORMAT_VERSION)
        self.assertEqual(r["tool_version"], V.tool_version())
        current, history = V.ruleset_history()
        self.assertEqual((r["ruleset_version"], r["ruleset_sha256"]), (current, history[current]))
        self.assertEqual(r["ruleset_sha256"], V.ruleset_from_tools(r["tools"]))
        self.assertEqual(r["ruleset_sha256"], V.ruleset_from_tools(r["tools"], current))
        self.assertEqual(self.fails(self.out), "")
        self.assertTrue(any(f"규칙 묶음 {current}" in x for x in self.lines))
        self.assertTrue(any(x.startswith("검사 8개: 통과 ") and "통과로 세는 것은" in x for x in self.lines), self.lines[-4:])
        page = pathlib.Path(self.out, "receipt.html").read_text(encoding="utf-8")
        self.assertIn("판정 근거", page)
        deck = json.loads(pathlib.Path(self.out, "deck.json").read_text(encoding="utf-8"))
        self.assertEqual((deck["tool_version"], deck["ruleset_version"]), (r["tool_version"], current))
        self.assertIn("규칙 묶음", pathlib.Path(self.out, "tables", "report.md").read_text(encoding="utf-8"))

    def test_missing_field_fails(self):
        d = self.copy("nofield")
        rewrite(d, lambda r: r.pop("ruleset_sha256"))
        self.assertIn("needs ruleset_sha256", self.fails(d))

    def test_wrong_ruleset_claims_fail(self):
        d = self.copy("rs-name")
        rewrite(d, lambda r: r.update(ruleset_version="999"))
        self.assertIn("not in this tool's ruleset history", self.fails(d))
        d = self.copy("rs-mod")
        rewrite(d, lambda r: r.update(ruleset_version=r["ruleset_version"] + "+modified"))
        self.assertIn("says modified", self.fails(d))
        d = self.copy("rs-tool")

        def swap(r):
            next(t for t in r["tools"] if t["name"] == "test-paths.ere")["sha256"] = "0" * 64
        rewrite(d, swap)
        self.assertIn("rule files listed in tools[] hash to", self.fails(d))

    def test_newer_format_is_refused_clearly(self):
        d = self.copy("fv9")
        rewrite(d, lambda r: r.update(format_version=9))
        got = self.fails(d)
        self.assertIn("format_version 9", got)
        self.assertIn("this tool reads 1, 2", got)

    def test_old_note_on_format_two_fails(self):
        d = self.copy("oldnote")
        rewrite(d, lambda r: r.update(note=R.NOTE_PUBLIC1))
        self.assertIn(f"must carry the note of format {V.FORMAT_VERSION}", self.fails(d))
        d = self.copy("v2note")
        rewrite(d, lambda r: r.update(note=R.NOTE_V2))  # 형식 2 의 NOTE 를 형식 3 증적에
        self.assertIn(f"must carry the note of format {V.FORMAT_VERSION}", self.fails(d))
        d = self.copy("noskip")
        rewrite(d, lambda r: r.pop("skip_dirs"))
        self.assertIn(f"format_version {V.FORMAT_VERSION} needs skip_dirs", self.fails(d))

    def test_version_fields_on_format_one_fail(self):
        d = self.copy("f1fields")
        rewrite(d, lambda r: r.pop("format_version"))
        self.assertIn("without format_version", self.fails(d))

    def test_custom_residue_is_modified(self):
        res = os.path.join(self.tmp, "my-residue.sh")
        shutil.copyfile(PROOF / "scan" / "residue.sh", res)
        with open(res, "a", encoding="utf-8") as f:
            f.write("# site copy\n")
        out = os.path.join(self.tmp, "custom")
        env = {"EXPECT": "kem,sig", "ALLOW": "none", "RECON": "none", "RESIDUE": res}
        r, code, _ = prove.run(str(EXAMPLES / "classic"), str(EXAMPLES / "pqc"), prove.Params(env), out, quiet=True)
        current, _ = V.ruleset_history()
        self.assertEqual(r["ruleset_version"], f"{current}+modified")
        self.assertEqual(self.fails(out), "")


class RemovedVerificationNote(unittest.TestCase):
    def base(self, fv):
        r = {"verdict": "pass", "weakening": {"review": [{"path": "a.java", "rule": "verify only returns success"}]},
             "allowlist": {"unreviewed": 0}}
        if fv:
            r["format_version"] = fv
        return r

    def test_format_two_shows_it(self):
        r = self.base(2)
        self.assertEqual(R.verdict_text(r), "통과(검증 호출 제거 1건 검토 필요)")
        self.assertEqual(R.verdict_text(r, en=True), "pass (1 removed verification needs review)")
        two = copy.deepcopy(r)
        two["weakening"]["review"].append({"path": "a.java", "rule": "verify calls dropped"})
        self.assertEqual(R.verdict_text(two, en=True), "pass (2 removed verifications need review)")

    def test_format_one_keeps_the_old_text(self):
        self.assertEqual(R.verdict_text(self.base(None)), "통과")  # 옛 receipt.html 이 그대로 맞게

    def test_fail_has_no_note(self):
        r = self.base(2)
        r["verdict"] = "fail"
        self.assertEqual(R.verdict_text(r), "실패")


RULESET = json.loads((PROOF / "scan" / "ruleset.json").read_text(encoding="utf-8"))
CUR = RULESET["current"]
ONE = {"about": RULESET["about"], "current": CUR, "versions": {CUR: RULESET["versions"][CUR]}}  # 지금 묶음 하나만 든 기록(꼴 시험용)
V010 = {"current": "1", "versions": {"1": RULESET["versions"]["1"]}}  # 0.1.0 이 낸 기록(묶음 1만)


def changelog(*sections):
    """CHANGELOG 흉내: (이름, 판정 영향 또는 None) 마다 '## [이름]' 절."""
    out = ["# Changelog", ""]
    for name, impact in sections:
        out += [f"## [{name}]" + ("" if name == "Unreleased" else " - 2026-12-01"), ""]
        if impact:
            out += [f"**Verdict impact (판정 영향): {impact}.**", ""]
        out += ["### Fixed", "", "- something", ""]
    return "\n".join(out)


def ruleset_with(**changes):
    doc = copy.deepcopy(ONE)
    doc["versions"][doc["current"]].update(changes)
    return doc


class VersionPolicy(unittest.TestCase):
    def test_this_tree_follows_the_policy(self):
        log = (PROOF / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertEqual(VP.check_tree(V.tool_version(), log, RULESET), [])

    def test_ruleset_record_lists_the_rule_files_that_changed(self):
        # 해시 고정 시험이 실패할 때 어느 파일이 바뀌었는지 바로 보이게: 기록의 files 와 지금 파일을 하나씩 맞춘다
        current, entries = V.ruleset_entries()
        now = {f["path"]: f["sha256"] for f in V.current_ruleset_files()}
        recorded = {f["path"]: f["sha256"] for f in entries[current]["files"]}
        self.assertEqual(sorted(p for p in now if now[p] != recorded.get(p)), [], "rule files changed since ruleset " + current)

    def test_old_ruleset_form_is_still_read(self):
        tmp = tempfile.mkdtemp(prefix="pqproof-rsold-")
        try:
            path = os.path.join(tmp, "ruleset.json")
            sha = RULESET["versions"]["1"]["sha256"]  # 옛 꼴은 묶음 1 시절에만 썼다
            pathlib.Path(path).write_text(json.dumps({"current": "1", "versions": {"1": sha}}), encoding="utf-8")
            self.assertEqual(V.ruleset_history(path), ("1", {"1": sha}))
            self.assertEqual(V.ruleset_entries(path)[1]["1"], {"sha256": sha, "since": None, "verdict_impact": None, "files": None,
                                                             "aliases": [], "comment_free": None})
            self.assertEqual(V.ruleset_label(sha, path), "1")
            self.assertEqual(VP.ruleset_doc(json.dumps({"current": "1", "versions": {"1": sha}}))["versions"]["1"], {"sha256": sha})
        finally:
            shutil.rmtree(tmp, ignore_errors=True)  # 이 시험이 만든 자기 폴더만

    def test_tree_mistakes_are_caught(self):
        ok_log = changelog(("Unreleased", "none"), ("0.1.0", "yes"))
        cases = [
            ("verdict ruleset first ships in a PATCH release", "0.1.1", changelog(("0.1.1", "yes"), ("0.1.0", "yes")),
             ruleset_with(since="0.1.1", verdict_impact="yes"), "a PATCH release"),
            ("PATCH entry says yes", "0.1.1", changelog(("0.1.1", "yes"), ("0.1.0", "yes")), ONE, "a PATCH release"),
            ("entry without a verdict-impact line", "0.1.0", changelog(("0.1.0", None)), ONE, "no '**Verdict impact"),
            ("unreleased without a verdict-impact line", "0.1.0", changelog(("Unreleased", None), ("0.1.0", "yes")), ONE,
             "[Unreleased] has no"),
            ("ruleset says yes, entry says none", "0.1.0", changelog(("0.1.0", "none")), ruleset_with(since="0.1.0", verdict_impact="yes"),
             "does not say yes"),
            ("old form", "0.1.0", ok_log, dict(ONE, versions={CUR: ONE["versions"][CUR]["sha256"]}), "old form"),
            ("current ruleset lists other files", "0.1.0", ok_log,
             ruleset_with(files=RULESET["versions"]["1"]["files"], sha256=RULESET["versions"]["1"]["sha256"]), "must list the rule files"),
            ("unknown rule file", "0.1.0", ok_log,
             dict(ONE, versions=dict(ONE["versions"], old=dict(RULESET["versions"]["1"], files=[{"path": "x.sh", "sha256": None}]))),
             "TOOL_NAMES knows"),
            ("files do not give sha256", "0.1.0", ok_log, ruleset_with(sha256="0" * 64), "not sha256"),
            ("verdict_impact missing", "0.1.0", ok_log, ruleset_with(verdict_impact="maybe"), "verdict_impact must be"),
            ("from 1.0 a verdict change bumps MAJOR", "1.1.0", changelog(("1.1.0", "yes")),
             ruleset_with(since="1.1.0", verdict_impact="yes"), "a PATCH release"),
            ("unreleased ruleset, unreleased entry says none", "0.1.0", changelog(("Unreleased", "none"), ("0.1.0", "yes")),
             ruleset_with(since="0.2.0", verdict_impact="yes"), "[Unreleased] does not say yes"),
        ]
        for name, version, log, rules, want in cases:
            with self.subTest(name):
                self.assertIn(want, "\n".join(VP.check_tree(version, log, rules)))

    def test_allowed_shapes(self):
        # 주석만 바뀐 묶음(verdict_impact no)은 PATCH 에서 나와도 된다. 아직 안 낸 묶음은 [Unreleased] 가 yes 면 된다
        self.assertEqual(VP.check_tree("0.1.1", changelog(("0.1.1", "none"), ("0.1.0", "yes")),
                                       ruleset_with(since="0.1.1", verdict_impact="no")), [])
        self.assertEqual(VP.check_tree("0.1.0", changelog(("0.1.0", "yes")), ruleset_with(since="0.1.0", verdict_impact="yes")), [])
        self.assertEqual(VP.check_tree("0.1.0", changelog(("Unreleased", "yes"), ("0.1.0", "yes")),
                                       ruleset_with(since="0.2.0", verdict_impact="yes")), [])
        self.assertEqual(VP.check_tree("1.0.0", changelog(("1.0.0", "yes")), ruleset_with(since="1.0.0", verdict_impact="yes")), [])

    def test_development_versions(self):
        # 다음 판 개발 판(X.Y.Z.devN): [Unreleased] 가 있어야 하고, 그 판의 날짜 붙은 절이 생기면 .dev 를 떼야 한다
        log = changelog(("Unreleased", "none"), ("0.1.0", "yes"))
        one = ruleset_with(since="0.1.0")  # 0.1.0 이 낸 묶음
        self.assertEqual(VP.release_of("0.2.0.dev0"), ("0.2.0", True))
        self.assertEqual(VP.release_of("0.2.0"), ("0.2.0", False))
        self.assertEqual(VP.check_tree("0.2.0.dev0", log, one), [])
        self.assertIn("needs a '## [Unreleased]'", "\n".join(VP.check_tree("0.2.0.dev0", changelog(("0.1.0", "yes")), one)))
        self.assertIn("drop .dev", "\n".join(VP.check_tree("0.2.0.dev0", changelog(("Unreleased", "none"), ("0.2.0", "none")), one)))
        self.assertIn("is not X.Y.Z", "\n".join(VP.check_tree("0.2.0dev0", log, one)))
        # [X.Y.Z.devN] 절은 날짜가 있든 없든 거부한다: 날짜 붙은 절이면 release.yml 날짜 확인을 넘어 개발 판이 PyPI 로 나간다
        dev_log = changelog(("Unreleased", "none"), ("0.2.0.dev0", "none"), ("0.1.0", "yes"))
        for text in (dev_log, dev_log.replace("## [0.2.0.dev0] - 2026-12-01", "## [0.2.0.dev0]")):
            self.assertIn("has '## [0.2.0.dev0]'", "\n".join(VP.check_tree("0.2.0.dev0", text, one)))
        # 그 릴리스 판의 묶음은 아직 안 낸 것: [Unreleased] 가 yes 여야 한다
        self.assertIn("[Unreleased] does not say yes",
                      "\n".join(VP.check_tree("0.2.0.dev0", log, ruleset_with(since="0.2.0", verdict_impact="yes"))))
        self.assertEqual(VP.check_tree("0.2.0.dev0", changelog(("Unreleased", "yes"), ("0.1.0", "yes")),
                                       ruleset_with(since="0.2.0", verdict_impact="yes")), [])
        # 사이트와 README 배지는 마지막 릴리스를 보인다
        self.assertEqual(VP.shown_version("0.2.0.dev0", log), "0.1.0")
        self.assertEqual(VP.shown_version("0.1.0", log), "0.1.0")
        gold = json.loads((PROOF / "tests" / "golden" / "verdicts.json").read_text(encoding="utf-8"))["runs"]
        moved = copy.deepcopy(gold)
        moved["m01-trust-all"]["verdict"] = "pass"
        base = VP.ruleset_doc(json.dumps(V010))
        self.assertIn("older than 0.1.0", "\n".join(VP.check_release("0.1.0.dev0", "0.1.0", base, base, gold, gold, log)[0]))
        self.assertIn("PATCH release after 0.1.0", "\n".join(VP.check_release("0.1.1.dev0", "0.1.0", base, base, moved, gold, log)[0]))
        self.assertIn("[Unreleased] does not say verdict impact yes",
                      "\n".join(VP.check_release("0.2.0.dev0", "0.1.0", base, base, moved, gold, log)[0]))
        # 앞 판 뒤에 태그 없이 낸 절(0.1.5)이 yes 면 된다
        between = changelog(("Unreleased", "none"), ("0.1.5", "yes"), ("0.1.0", "yes"))
        self.assertEqual(VP.check_release("0.2.0.dev0", "0.1.0", base, base, moved, gold, between)[0], [])

    def test_release_comparison(self):
        gold = json.loads((PROOF / "tests" / "golden" / "verdicts.json").read_text(encoding="utf-8"))["runs"]
        moved = copy.deepcopy(gold)
        moved["m01-trust-all"]["verdict"] = "pass"
        relabeled = {k: dict(v, ruleset_version="2") for k, v in gold.items()}
        base = VP.ruleset_doc(json.dumps(V010))
        new_no = copy.deepcopy(base)
        new_no["versions"]["2"] = dict(base["versions"]["1"], sha256="1" * 64, since="0.1.1", verdict_impact="no")
        new_no["current"] = "2"
        new_yes = copy.deepcopy(new_no)
        new_yes["versions"]["2"]["verdict_impact"] = "yes"
        rows = [
            ("0.1.1", "0.1.0", base, gold, [], []),
            ("0.1.1", "0.1.0", base, moved, ["PATCH release after 0.1.0", "m01-trust-all"], []),
            ("0.2.0", "0.1.0", base, moved, [], []),
            ("0.1.1", "0.1.0", new_no, relabeled, [], []),
            ("0.1.1", "0.1.0", new_yes, gold, ["ruleset 1 -> 2 with verdict impact yes"], []),
            ("1.1.0", "1.0.0", base, moved, ["from 1.0 a verdict change bumps MAJOR"], []),
            ("2.0.0", "1.0.0", base, moved, [], []),
            ("0.0.9", "0.1.0", base, gold, ["older than 0.1.0"], []),
            ("0.1.0", "0.1.0", base, moved, [], ["the next release must be MINOR"]),
            ("0.1.0", "0.1.0", base, gold, [], ["a PATCH release is allowed"]),
        ]
        for version, base_v, rules_now, gold_now, want_bad, want_notes in rows:
            with self.subTest(version=version, base=base_v, bad=want_bad, notes=want_notes):
                yes = changelog(("Unreleased", "yes"), (version, "yes"), (base_v, "yes"))
                bad, notes = VP.check_release(version, base_v, rules_now, base, gold_now, gold, yes)
                self.assertEqual(bool(bad), bool(want_bad), bad)
                for w in want_bad:
                    self.assertIn(w, "\n".join(bad))
                for w in want_notes:
                    self.assertIn(w, "\n".join(notes))

    def test_a_ruleset_for_the_next_release_after_a_patch_bump(self):
        # 0.1.1 은 묶음 1로 나갔고(since 0.1.0), 묶음 2(since 0.2.0)는 다음 릴리스 몫이다: 0.1.1 을 PATCH 위반으로 보지 않고
        # [Unreleased] 가 yes 이길 바란다. 묶음 2 의 since 가 0.1.1 이면(이 버전이 낸 것) 예전처럼 PATCH 위반이다
        gold = json.loads((PROOF / "tests" / "golden" / "verdicts.json").read_text(encoding="utf-8"))["runs"]
        base = VP.ruleset_doc(json.dumps(V010))
        now = copy.deepcopy(base)
        now["versions"]["2"] = dict(base["versions"]["1"], sha256="2" * 64, since="0.2.0", verdict_impact="yes")
        now["current"] = "2"
        log = changelog(("Unreleased", "yes"), ("0.1.1", "none"), ("0.1.0", "yes"))
        bad, notes = VP.check_release("0.1.1.dev0", "0.1.0", now, base, gold, gold, log)
        self.assertEqual(bad, [])
        self.assertIn("ruleset 2 ships in 0.2.0: the next release must be MINOR", "\n".join(notes))
        bad, _ = VP.check_release("0.1.1", "0.1.0", now, base, gold, gold, log)
        self.assertIn("__version__ 0.1.1 is a release version, but ruleset 2 is recorded for 0.2.0", "\n".join(bad))
        bad, _ = VP.check_release("0.1.1", "0.1.0", now, base, gold, gold, changelog(("Unreleased", "none"), ("0.1.1", "none"), ("0.1.0", "yes")))
        self.assertIn("CHANGELOG.md [Unreleased] does not say verdict impact yes", "\n".join(bad))
        now["versions"]["2"]["since"] = "0.1.1"
        bad, _ = VP.check_release("0.1.1", "0.1.0", now, base, gold, gold, log)
        self.assertIn("0.1.1 is a PATCH release after 0.1.0", "\n".join(bad))
        self.assertEqual(VP.shipped_ruleset(now, "0.1.0"), "1")
        # 태그 때는 같은 상태를 막는다: v0.1.1 휠이 묶음 2 의 규칙 파일을 싣게 된다
        now["versions"]["2"]["since"] = "0.2.0"
        self.assertIn("a v0.1.1 tag would ship ruleset 2, recorded for 0.2.0", "\n".join(VP.check_tag("0.1.1", now)))
        self.assertIn("development version", "\n".join(VP.check_tag("0.2.0.dev0", now)))
        self.assertEqual(VP.check_tag("0.2.0", now), [])
        self.assertEqual(VP.check_tag("0.2.1", now), [])
        # 앞 판 이하로 적힌 since 는 태그 검사를 통과하므로 비교 단계가 막는다
        now["versions"]["2"]["since"] = "0.1.0"
        bad, _ = VP.check_release("0.1.1", "0.1.0", now, base, gold, gold, log)
        self.assertIn("ruleset 2 is new since 0.1.0, but its since 0.1.0 is not a release after 0.1.0", "\n".join(bad))
        now["versions"]["2"]["since"] = "0.1.1"
        bad, _ = VP.check_release("0.2.0.dev0", "0.1.0", now, base, gold, gold, log)
        self.assertIn("its since 0.1.1 is not a release after 0.1.0 that is at least 0.2.0", "\n".join(bad))
        bad, _ = VP.check_release("0.2.0", "0.2.0", base, now, gold, gold, log)
        self.assertFalse(any("is new since" in b for b in bad), bad)
        two = copy.deepcopy(now)
        two["versions"]["2"]["since"] = "0.2.0"
        two["versions"]["3"] = dict(two["versions"]["2"], sha256="3" * 64)
        two["current"] = "3"
        self.assertEqual(VP.shipped_ruleset(two, "0.2.0"), "3")
        with self.assertRaises(SystemExit) as stop, contextlib.redirect_stderr(io.StringIO()):
            VP.main(["--tag", "--site-only"])
        self.assertEqual(stop.exception.code, 2)

    def test_moved_verdicts_need_yes_in_the_changelog(self):
        gold = json.loads((PROOF / "tests" / "golden" / "verdicts.json").read_text(encoding="utf-8"))["runs"]
        moved = copy.deepcopy(gold)
        moved["m06-d2-test-file-key"]["checks"]["c-classic"] = "fail"
        base = VP.ruleset_doc(json.dumps(V010))
        bad, _ = VP.check_release("0.2.0", "0.1.0", base, base, moved, gold, changelog(("0.2.0", "none"), ("0.1.0", "yes")))
        self.assertIn("CHANGELOG.md [0.2.0] does not say verdict impact yes", "\n".join(bad))
        bad, _ = VP.check_release("0.1.0", "0.1.0", base, base, moved, gold, changelog(("Unreleased", "none"), ("0.1.0", "yes")))
        self.assertIn("CHANGELOG.md [Unreleased] does not say verdict impact yes", "\n".join(bad))
        bad, _ = VP.check_release("0.1.0", "0.1.0", base, base, moved, gold, changelog(("Unreleased", "yes"), ("0.1.0", "yes")))
        self.assertEqual(bad, [])

    def test_workflows_run_the_policy(self):
        wf = PROOF / ".github" / "workflows"
        if not wf.is_dir():
            self.assertEqual(PROOF.name, "_tool")  # 설치본에는 워크플로가 없다
            return
        self.assertIn("python3 -I tests/version_policy.py", (wf / "ci.yml").read_text(encoding="utf-8"))
        rel = (wf / "release.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -I tests/version_policy.py", rel)
        self.assertIn("--base", rel)
        # 사이트만 바뀐 push 는 ci.yml 이 돌지 않으므로(paths-ignore docs/**) Pages 배포 앞에서 사이트 판을 따로 본다
        self.assertIn("python3 -I tests/version_policy.py --site-only", (wf / "pages.yml").read_text(encoding="utf-8"))

    def test_release_refuses_a_development_version(self):
        # release.yml 의 태그 확인 스크립트를 그대로 꺼내 돌린다: 날짜 붙은 [X.Y.Z.devN] 절이 있어도 .devN 판은 태그로 못 나간다
        wf = PROOF / ".github" / "workflows" / "release.yml"
        if not wf.is_file():
            self.assertEqual(PROOF.name, "_tool")
            return
        m = re.search(r"python3 - \"\$TAG\" <<'EOF'\n(.*?)\n\s*EOF\n", wf.read_text(encoding="utf-8"), re.S)
        self.assertIsNotNone(m, "release.yml 의 태그 확인 스크립트를 찾지 못했다")
        script = "\n".join(line.strip() for line in m[1].splitlines())
        for version, ok in (("0.2.0", True), ("0.2.0.dev0", False)):
            with self.subTest(version), tempfile.TemporaryDirectory() as d:
                pathlib.Path(d, "src", "pqproof").mkdir(parents=True)
                pathlib.Path(d, "src", "pqproof", "__init__.py").write_text(f'__version__ = "{version}"\n', encoding="utf-8")
                pathlib.Path(d, "CHANGELOG.md").write_text(changelog(("Unreleased", "none"), (version, "none"), ("0.1.0", "yes")), encoding="utf-8")
                run = subprocess.run([sys.executable, "-I", "-c", script, f"v{version}"], cwd=d, capture_output=True, text=True)
                self.assertEqual(run.returncode == 0, ok, run.stderr)
                if not ok:
                    self.assertIn("is not a release X.Y.Z", run.stderr)


def site_html(info):
    return ('<html><body><p>site</p><script type="application/json" id="data-build">' + json.dumps(info)
            + '</script><script type="application/json" id="data-kat">{}</script></body></html>')


class ReadmeBadge(unittest.TestCase):
    def test_the_pypi_badge_names_this_version(self):
        version = VP.shown_version(VP.V.tool_version(), (PROOF / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertEqual(VP.readme_problems(version), [])
        bad = VP.readme_problems("9.9.9")
        self.assertEqual(len(bad), 2, bad)
        self.assertIn(f"says v{version}", bad[0])
        self.assertIn("pypi-v9.9.9-blue", bad[0])


class SiteCheck(unittest.TestCase):
    """tests/version_policy.py check_site: 판을 올렸는데 docs/index.html 을 다시 만들지 않으면 CI·릴리스·Pages 가 멈춘다."""

    def setUp(self):
        self.kat = VP.kat_counts(json.loads((PROOF / "scan" / "kat-kpqc.json").read_text(encoding="utf-8")))
        self.ver = VP.shown_version(V.tool_version(), (PROOF / "CHANGELOG.md").read_text(encoding="utf-8"))  # 개발 판이면 마지막 릴리스
        self.rs = VP.shipped_ruleset(RULESET, self.ver) or RULESET["current"]  # 사이트가 보일 묶음: 이 판이 낸 것
        self.good = {"schema": "pqproof-site-build 1", "tool_version": self.ver, "release_date": "2026-11-20", "ruleset": str(self.rs),
                     "format_version": V.FORMAT_VERSION, "format_reads": list(V.FORMAT_READS), "tests_version": self.ver,
                     "example_version": self.ver, "release_top": self.ver,
                     "kat": dict(self.kat, checked="2026-11-19"), "stale": False}

    def check(self, info, version=None):
        return VP.check_site(version or self.ver, self.rs, V.FORMAT_VERSION, V.FORMAT_READS, info, self.kat)

    def test_kat_counts(self):
        self.assertEqual((self.kat["algorithms"], self.kat["params"]), (4, 16))
        # 참조판과 알려진 변형(공개된 참조판과 맞지 않는 KAT)을 나눠 센다: 사이트가 35판 전부를 참조판이라 부르지 않게
        roles = [v.get("role") for a in json.loads((PROOF / "scan" / "kat-kpqc.json").read_text(encoding="utf-8"))["algorithms"].values()
                 for p in a["params"].values() for v in p["variants"]]
        self.assertEqual(self.kat["references"], roles.count("reference"))
        self.assertLess(self.kat["references"], self.kat["versions"])
        self.assertEqual(self.kat["versions"], sum(len(p["variants"]) for a in json.loads((PROOF / "scan" / "kat-kpqc.json").read_text(encoding="utf-8"))["algorithms"].values() for p in a["params"].values()))
        self.assertTrue(all(isinstance(v, str) for v in self.kat["latest"].values()), self.kat["latest"])

    def test_a_site_built_for_this_version_passes(self):
        self.assertEqual(self.check(self.good), [])

    def test_a_version_bump_without_a_rebuild_fails(self):
        # 버전업 흉내: 패키지만 다음 판이고 사이트는 지금 판 그대로
        bad = self.check(self.good, version="9.9.9")
        self.assertEqual(len(bad), 4, bad)
        self.assertIn("the package is 9.9.9", bad[0])
        self.assertIn("rebuild docs/index.html", bad[0])

    def test_each_field_is_checked(self):
        cases = [("tool_version", "0.0.1", "the tool version"), ("tests_version", "0.0.1", "public test numbers"),
                 ("example_version", "0.0.1", "example output"), ("release_top", "0.0.1", "top release entry"),
                 ("ruleset", "1", "ruleset 1"), ("format_version", 1, "evidence format 1"), ("format_reads", [1, 2], "reads formats"),
                 ("stale", True, "--allow-stale"), ("stale", None, "--allow-stale"), ("schema", "other", "schema")]
        for key, value, want in cases:
            with self.subTest(key=key, value=value):
                self.assertIn(want, "\n".join(self.check(dict(self.good, **{key: value}))))
        for key in ("algorithms", "params", "versions", "excerpts", "references"):
            with self.subTest(kat=key):
                kat = dict(self.good["kat"], **{key: self.good["kat"][key] + 1})
                self.assertIn(f"KAT list {key}", "\n".join(self.check(dict(self.good, kat=kat))))
        latest = dict(self.good["kat"]["latest"], **{"smaug-t": "1.1.1"})
        self.assertIn("KAT list latest", "\n".join(self.check(dict(self.good, kat=dict(self.good["kat"], latest=latest)))))
        self.assertIn("no readable data-build block", "\n".join(self.check(None)))

    def test_same_version_mismatch_does_not_ask_for_a_version_change(self):
        # 판은 그대로인데 규칙 묶음만 다르면 '판 올림과 같은 커밋' 안내가 아니라 이 판으로 다시 만들라는 안내
        bad = "\n".join(self.check(dict(self.good, ruleset="1")))
        self.assertIn(f"but {self.ver} ships ruleset {self.rs}", bad)
        self.assertIn("rebuild docs/index.html for this version", bad)
        self.assertNotIn("same commit as the version change", bad)

    def test_a_ruleset_for_the_next_release_keeps_the_site(self):
        # 다음 릴리스 몫 묶음(since 가 지금 판보다 뒤)이 트리에 있으면 사이트는 이 판이 낸 묶음과 비교하고, KAT 목록·증적 형식은 판 올림 때 본다
        rules = copy.deepcopy(RULESET)
        nxt = "next-test"
        shipped = str(VP.shipped_ruleset(RULESET, self.ver))  # 이 판이 낸 묶음(트리에 다음 릴리스 몫 묶음이 이미 있어도 같다)
        rules["versions"][nxt] = dict(rules["versions"][str(self.rs)], sha256="f" * 64, since="99.0.0")
        rules["current"] = nxt
        expect, note = VP.site_expected(self.ver, rules)
        self.assertEqual(str(expect), shipped)
        self.assertIn("ships in 99.0.0", note)
        more_kat = dict(self.kat, versions=self.kat["versions"] + 1)
        self.assertEqual(VP.check_site(self.ver, expect, None, None, self.good, None), [])
        self.assertIn("KAT list versions", "\n".join(VP.check_site(self.ver, expect, V.FORMAT_VERSION, V.FORMAT_READS, self.good, more_kat)))
        # 판을 올리면(그 묶음을 낸 판) 다시 엄격하다: 사이트를 새 묶음으로 다시 만들어야 한다
        expect, note = VP.site_expected("99.0.0", rules)
        self.assertEqual((expect, note), (nxt, None))
        self.assertTrue(VP.check_site("99.0.0", expect, V.FORMAT_VERSION, V.FORMAT_READS, self.good, self.kat))
        # 지금 트리: 사이트는 이 판이 낸 묶음과 비교한다(다음 릴리스 몫 묶음이 있으면 알림이 붙는다)
        expect, note = VP.site_expected(self.ver, RULESET)
        self.assertEqual(str(expect), shipped)
        self.assertEqual(note is None, shipped == str(RULESET["current"]))

    def test_release_date_and_visible_marks(self):
        chip = (self.ver, "2026-11-20")
        stamp = (self.ver, str(self.rs), str(V.FORMAT_VERSION), self.ver)
        ok = {"chip": chip, "stamp": stamp}
        self.assertEqual(self.check_full(self.good, "2026-11-20", ok), [])
        cases = [("2026-11-21", ok, "CHANGELOG.md gives 2026-11-21"), ("", ok, "has no date"),
                 ("2026-11-20", dict(ok, chip=("0.0.1", "2026-11-20")), "version chip reads v0.0.1"),
                 ("2026-11-20", dict(ok, chip=None), "no visible version chip"),
                 ("2026-11-20", dict(ok, stamp=(self.ver, "1", str(V.FORMAT_VERSION), self.ver)), "build line reads"),
                 ("2026-11-20", dict(ok, stamp=None), "no visible build line")]
        for date, vis, want in cases:
            with self.subTest(want=want):
                self.assertIn(want, "\n".join(self.check_full(self.good, date, vis)))
        # data-build 만 다음 판으로 고친 사이트(보이는 칩·바닥 줄은 옛 판): 통과하지 않는다
        forged = dict(self.good, tool_version="9.9.9", tests_version="9.9.9", example_version="9.9.9", release_top="9.9.9")
        self.assertIn("version chip reads", "\n".join(VP.check_site("9.9.9", self.rs, V.FORMAT_VERSION, V.FORMAT_READS, forged, self.kat, "2026-11-20", ok)))

    def check_full(self, info, date, visible):
        return VP.check_site(self.ver, self.rs, V.FORMAT_VERSION, V.FORMAT_READS, info, self.kat, release_date=date, visible=visible)

    def test_site_visible_reads_the_chip_and_the_build_line(self):
        html = ('<a class="ver-chip" href="#sec-version" title="v"><span class="nw">v0.3.0 · 2026-11-20</span></a>'
                '<span class="mono">build 2026-11-20 03:54 KST · pqproof 0.3.0 · ruleset 3 · format 4 · tests 0.3.0 2026-11-20 · kat 35</span>')
        self.assertEqual(VP.site_visible(html), {"chip": ("0.3.0", "2026-11-20"), "stamp": ("0.3.0", "3", "4", "0.3.0")})
        self.assertEqual(VP.site_visible("<p>none</p>"), {"chip": None, "stamp": None})

    def test_site_info_reads_the_block(self):
        tmp = tempfile.mkdtemp(prefix="pqproof-site-")
        try:
            path = os.path.join(tmp, "index.html")
            pathlib.Path(path).write_text(site_html(self.good), encoding="utf-8")
            self.assertEqual(VP.site_info(path), self.good)
            pathlib.Path(path).write_text("<html><body>no block</body></html>", encoding="utf-8")
            self.assertIsNone(VP.site_info(path))
            pathlib.Path(path).write_text('<script type="application/json" id="data-build">{broken</script>', encoding="utf-8")
            self.assertIsNone(VP.site_info(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)  # 이 시험이 만든 자기 폴더만


if __name__ == "__main__":
    unittest.main()
