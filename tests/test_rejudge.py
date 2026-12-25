"""tools/rejudge.py: 지난 증적 폴더의 트리를 다른 프로필로 다시 판정하고, 바뀐 트리는 거부한다."""
import importlib.util
import json
import io
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402

spec = importlib.util.spec_from_file_location("rejudge", PROOF / "tools" / "rejudge.py")
rj = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rj)

CLASSIC = PROOF / "examples" / "classic"
PQC = PROOF / "examples" / "pqc"


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Rejudge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-rejudge-")
        cls.cache = {}
        cls.orig = os.path.join(cls.tmp, "classic")
        cls.fixed = os.path.join(cls.tmp, "pqc")
        shutil.copytree(CLASSIC, cls.orig)
        shutil.copytree(PQC, cls.fixed)
        ev = os.path.join(cls.tmp, "evidence")
        r, code, _ = prove.run(cls.orig, cls.fixed, prove.Params({"ALLOW": "none", "RECON": "none"}), ev, cls.cache,
                               quiet=True)
        cls.evidence = ev
        cls.first = r
        cls.first_code = code

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_rejudge_cnsa2_fails_c_expect(self):
        self.assertEqual((self.first["verdict"], self.first_code, self.first["params"]["profile"]),
                         ("pass", 0, "nist-cat3"), self.first["checks"])
        out = os.path.join(self.tmp, "cnsa2")
        ok, line, dest = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertTrue(ok, line)
        self.assertEqual(dest, out)
        with open(os.path.join(out, "receipt.json"), encoding="utf-8") as f:
            new = json.load(f)
        self.assertEqual(new["params"]["profile"], "cnsa2")
        status = {c["id"]: c["status"] for c in new["checks"]}
        self.assertEqual(status["c-expect"], "fail", new["checks"])
        self.assertEqual(new["verdict"], "fail")
        self.assertIn("nist-cat3 pass", line)
        self.assertIn("cnsa2 fail", line)
        self.assertIn(out, line)
        # 예전 증적 폴더는 그대로다
        with open(os.path.join(self.evidence, "receipt.json"), encoding="utf-8") as f:
            old = json.load(f)
        self.assertEqual(old["receipt_id"], self.first["receipt_id"])
        # 새 증적도 스스로를 다시 확인한다
        self.assertEqual([w for ok_, w in rj.rc.verify(out) if not ok_], [])

    def test_changed_tree_is_refused(self):
        # 고친 판 복사본에 파일을 하나 더하면 트리 해시가 달라져 다시 판정하지 않는다
        pathlib.Path(self.fixed, "extra-rejudge.txt").write_text("changed\n", encoding="utf-8")
        self.addCleanup(lambda: os.remove(os.path.join(self.fixed, "extra-rejudge.txt")))
        out = os.path.join(self.tmp, "changed")
        ok, line, dest = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertFalse(ok, line)
        self.assertIsNone(dest)
        self.assertIn("건너뜀", line)
        self.assertIn("트리 해시가 다르다", line)
        self.assertFalse(os.path.exists(out))

    def test_tree_changed_between_check_and_run_is_skipped(self):
        # 확인 뒤 prove.run 이 트리를 걷기 전에 파일이 생기면 새 영수증의 트리 해시가 달라진다: 판정하지 않고 건너뛴다
        late = os.path.join(self.fixed, "late-rejudge.java")
        out = os.path.join(self.tmp, "late-tree")
        real = prove.run

        def add_late(*a, **k):
            pathlib.Path(late).write_text("class Late {}\n", encoding="utf-8")
            return real(*a, **k)

        prove.run = add_late
        try:
            ok, line, dest = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
        finally:
            prove.run = real
            if os.path.exists(late):
                os.remove(late)
        self.assertFalse(ok, line)
        self.assertIsNone(dest)
        self.assertIn("건너뜀", line)
        self.assertIn("바뀌었다", line)
        self.assertFalse(os.path.exists(out))

    def test_main_skips_a_folder_without_receipt(self):
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty, exist_ok=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = rj.main([empty, "--profile", "cnsa2"])
        self.assertEqual(code, 1)
        self.assertIn("건너뜀", buf.getvalue())
        self.assertIn("receipt.json", buf.getvalue())

    def _main(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = rj.main(list(args))
        return code, buf.getvalue()

    def test_main_prints_one_line_per_folder(self):
        # main() 은 quiet=True 로 돌려 증적마다 한 줄만 찍는다(전체 보고서가 아니다)
        out = os.path.join(self.tmp, "one-line")
        try:
            code, text = self._main(self.evidence, "--profile", "cnsa2", "--out", out)
            self.assertEqual(code, 0, text)
            lines = [x for x in text.splitlines() if x.strip()]
            self.assertEqual(len(lines), 1, text)
            self.assertIn("nist-cat3 pass", text)
            self.assertIn("cnsa2 fail", text)
            self.assertNotIn("VERDICT=", text)
            self.assertTrue(os.path.isfile(os.path.join(out, "receipt.json")))
        finally:
            shutil.rmtree(out, ignore_errors=True)

    def test_tampered_receipt_is_refused(self):
        # receipt.json 의 판정을 고치면 --verify 가 거부하는 증적이다. 다시 판정하지 않고 옛 판정도 믿지 않는다
        bad = os.path.join(self.tmp, "tampered")
        shutil.copytree(self.evidence, bad)
        path = os.path.join(bad, "receipt.json")
        text = pathlib.Path(path).read_text(encoding="utf-8").replace('"verdict": "pass"', '"verdict": "fail"', 1)
        pathlib.Path(path).write_text(text, encoding="utf-8")
        out = os.path.join(self.tmp, "tampered-out")
        ok, line, _ = rj.rejudge(bad, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertFalse(ok, line)
        self.assertIn("--verify", line)
        self.assertFalse(os.path.exists(out))

    def test_bad_shapes_do_not_stop_the_batch(self):
        listy = os.path.join(self.tmp, "listy")
        os.makedirs(listy)
        pathlib.Path(listy, "receipt.json").write_text("[]", encoding="utf-8")
        params = os.path.join(self.tmp, "params-list")
        shutil.copytree(self.evidence, params)
        path = os.path.join(params, "receipt.json")
        r = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        r["params"] = [1]
        pathlib.Path(path).write_text(json.dumps(r), encoding="utf-8")
        out = os.path.join(self.tmp, "batch")
        code, text = self._main(listy, params, self.evidence, "--profile", "cnsa2", "--out", out)
        self.assertEqual(code, 1)
        self.assertEqual(text.count("건너뜀"), 2, text)
        self.assertIn("cnsa2 fail", text)
        self.assertTrue(os.path.isfile(os.path.join(out, "evidence", "receipt.json")))

    def test_out_inside_old_evidence_or_trees_is_refused(self):
        for name, parent in (("evidence", self.evidence), ("orig", self.orig), ("fixed", self.fixed)):
            before = sorted(os.listdir(parent))
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", os.path.join(parent, "cnsa2"), quiet=True, cache=self.cache)
            self.assertFalse(ok, name)
            self.assertIn("출력 폴더", line)
            self.assertEqual(sorted(os.listdir(parent)), before)
        # 링크로 돌아 들어가도 같다
        link = os.path.join(self.tmp, "link-to-evidence")
        os.symlink(self.evidence, link)
        ok, line, _ = rj.rejudge(self.evidence, "cnsa2", os.path.join(link, "cnsa2"), quiet=True, cache=self.cache)
        self.assertFalse(ok, line)
        self.assertIn("출력 폴더", line)

    def test_out_precheck_guards_listed_input_path_when_tree_check_fails(self):
        # 입력 트리 해시가 틀려 확인에 실패한 폴더도, 영수증에 적힌 입력 경로 안으로는 --out 을 받지 않는다
        ev2 = os.path.join(self.tmp, "ev-copy")
        shutil.copytree(self.evidence, ev2)
        extra = os.path.join(self.fixed, "late-precheck.java")
        pathlib.Path(extra).write_text("class Late {}\n", encoding="utf-8")
        target = os.path.join(self.fixed, "new")
        try:
            code, text = self._main(ev2, "--profile", "cnsa2", "--out", target)
        finally:
            os.remove(extra)
        self.assertEqual(code, 2, text)
        self.assertIn("멈춘다", text)
        self.assertFalse(os.path.exists(target))

    def _legacy_setup(self, with_old_skipped_folder=True):
        tree = os.path.join(self.tmp, "legacy-tree")
        os.makedirs(os.path.join(tree, "sub", "target"), exist_ok=True)
        with open(os.path.join(tree, "A.java"), "w") as f:
            f.write("class A {}\n")
        if with_old_skipped_folder:
            with open(os.path.join(tree, "sub", "target", "X.java"), "w") as f:
                f.write("class X {}\n")
        digest = rj.rc.tree_sha256(rj.rc.tree_files(tree, rj.rc.LEGACY))
        side = {"path": tree, "tree_sha256": digest}
        return tree, {"inputs": {"orig": dict(side), "fixed": dict(side)}}

    def test_legacy_tree_is_skipped_when_old_and_current_file_lists_differ(self):
        tree, receipt = self._legacy_setup(with_old_skipped_folder=True)
        real = rj.rc._tree_rules
        rj.rc._tree_rules = lambda folder, r: rj.rc.LEGACY
        try:
            checked, run_in, why = rj.check_tree(self.evidence, receipt, "orig")
            self.assertIsNone(checked)
            self.assertIsNone(run_in)
            self.assertIn("파일 목록이 달라", why)
            self.assertFalse(os.path.exists(os.path.join(tree, "new-evidence.in")))
        finally:
            rj.rc._tree_rules = real
            shutil.rmtree(tree)

    def test_legacy_matching_tree_replays_original_without_in_copy(self):
        tree, receipt = self._legacy_setup(with_old_skipped_folder=False)
        real = (rj.rc._tree_rules, rj.load_receipt)
        rj.rc._tree_rules = lambda folder, r: rj.rc.LEGACY
        rj.load_receipt = lambda folder: receipt
        out = os.path.join(self.tmp, "legacy-new")
        existing_in = out + ".in"
        os.makedirs(existing_in)
        pathlib.Path(existing_in, "mine.txt").write_text("keep\n", encoding="utf-8")
        try:
            checked, run_in, why = rj.check_tree(self.evidence, receipt, "orig")
            self.assertIsNone(why)
            self.assertEqual((checked, run_in), (tree, tree))
            ok, line, new = rj.rejudge(self.evidence, "cnsa2", os.path.join(tree, "new-evidence"), quiet=True)
            self.assertFalse(ok, line)
            self.assertFalse(os.path.exists(os.path.join(tree, "new-evidence")))
            ok, line, new = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
            self.assertTrue(ok, line)
            with open(os.path.join(new, "receipt.json"), encoding="utf-8") as f:
                inputs = json.load(f)["inputs"]
            for side in ("orig", "fixed"):
                self.assertEqual(inputs[side]["path"], tree, inputs[side]["path"])
            self.assertTrue(pathlib.Path(existing_in, "mine.txt").is_file())
        finally:
            rj.rc._tree_rules, rj.load_receipt = real
            shutil.rmtree(tree, ignore_errors=True)
            shutil.rmtree(out, ignore_errors=True)
            shutil.rmtree(existing_in, ignore_errors=True)

    def test_failed_replay_removes_its_own_output_so_retry_works(self):
        out = os.path.join(self.tmp, "partial-out")
        real = prove.run

        def run_then_fail(orig, fixed, params, target=None, *a, **k):
            real(orig, fixed, params, target, *a, **k)
            self.assertTrue(os.path.isdir(out))
            raise OSError("disk full")

        prove.run = run_then_fail
        try:
            ok, line, new = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
        finally:
            prove.run = real
        self.assertFalse(ok, line)
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists(out + ".in"))
        try:
            ok, line, new = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
            self.assertTrue(ok, line)
        finally:
            shutil.rmtree(out, ignore_errors=True)
            shutil.rmtree(out + ".in", ignore_errors=True)

    def test_failed_replay_keeps_a_preexisting_output(self):
        out = os.path.join(self.tmp, "existing-out")
        os.makedirs(out)
        pathlib.Path(out, "mine.txt").write_text("keep\n", encoding="utf-8")
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
            self.assertFalse(ok, line)
            self.assertTrue(os.path.isfile(os.path.join(out, "mine.txt")))
        finally:
            shutil.rmtree(out, ignore_errors=True)
            shutil.rmtree(out + ".in", ignore_errors=True)

    def test_output_created_by_another_run_during_the_replay_is_kept(self):
        # 다시 판정하는 사이에 다른 실행이 새 출력 폴더를 만들면, 덮어쓰지도 지우지도 않는다
        out = os.path.join(self.tmp, "raced-out")
        real = prove.run

        def run_then_other(orig, fixed, params, target=None, *a, **k):
            os.makedirs(out, exist_ok=True)
            pathlib.Path(out, "mine.txt").write_text("other\n", encoding="utf-8")
            return real(orig, fixed, params, target, *a, **k)

        prove.run = run_then_other
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache=self.cache)
        finally:
            prove.run = real
        self.assertFalse(ok, line)
        self.assertIn("이미 있다", line)
        self.assertTrue(os.path.isfile(os.path.join(out, "mine.txt")))
        shutil.rmtree(out, ignore_errors=True)

    def test_check_mode_receipt_is_rejudged(self):
        # check 증적(params.mode 가 check)도 같은 모드로 다시 판정한다
        ev = os.path.join(self.tmp, "ev-check")
        r, code, _ = prove.run(self.fixed, self.fixed, prove.Params({"ALLOW": "none", "RECON": "none"}, mode="check"),
                               ev, self.cache, quiet=True)
        self.assertEqual((r["params"]["mode"], r["verdict"], code), ("check", "pass", 0))
        out = os.path.join(self.tmp, "ev-check-cnsa2")
        ok, line, dest = rj.rejudge(ev, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertTrue(ok, line)
        self.assertEqual(dest, out)
        with open(os.path.join(out, "receipt.json"), encoding="utf-8") as f:
            new = json.load(f)
        self.assertEqual((new["params"]["mode"], new["params"]["profile"], new["verdict"]), ("check", "cnsa2", "fail"))
        self.assertEqual([w for ok_, w in rj.rc.verify(out) if not ok_], [])
        self.assertIn("cnsa2 fail", line)
        shutil.rmtree(out, ignore_errors=True)
        shutil.rmtree(ev, ignore_errors=True)

    def test_receipt_paths_are_not_run_or_read(self):
        with open(os.path.join(self.evidence, "receipt.json"), encoding="utf-8") as f:
            r = json.load(f)
        r["tools"] = [dict(t, version="custom") if t.get("name") == "residue" else t for t in r["tools"]]
        with self.assertRaises(ValueError) as cm:
            rj.params_env(self.evidence, r, "cnsa2")
        self.assertIn("RESIDUE", str(cm.exception))
        with open(os.path.join(self.evidence, "receipt.json"), encoding="utf-8") as f:
            r = json.load(f)
        r["java"]["residue_kind"] = "custom"  # 도구 목록 버전은 그대로여도 java.residue_kind 가 custom 이면 거부한다
        with self.assertRaises(ValueError) as cm:
            rj.params_env(self.evidence, r, "cnsa2")
        self.assertIn("RESIDUE", str(cm.exception))
        with open(os.path.join(self.evidence, "receipt.json"), encoding="utf-8") as f:
            r = json.load(f)
        r["params"]["allow"] = "/etc/passwd"  # 사본(artifacts/allow-list.json)이 없으면 그 경로를 읽지 않고 거부한다
        with self.assertRaises(ValueError):
            rj.params_env(self.evidence, r, "cnsa2")
        r["params"]["allow"] = ""
        r["params"]["recon"] = "/etc/passwd"
        with self.assertRaises(ValueError):
            rj.params_env(self.evidence, r, "cnsa2")
        r["params"]["recon"] = ""
        r["params"]["tls_targets"] = ["example.invalid:443#/etc/passwd"]
        with self.assertRaises(ValueError) as cm:
            rj.params_env(self.evidence, r, "cnsa2")
        self.assertIn("TLS_TARGETS", str(cm.exception))

    def test_disabled_settings_stay_disabled(self):
        with open(os.path.join(self.evidence, "receipt.json"), encoding="utf-8") as f:
            r = json.load(f)
        env = rj.params_env(self.evidence, r, "cnsa2")
        self.assertEqual((env["ALLOW"], env["RECON"], env["EXCLUDE"], env["PROFILE"]), ("none", "none", "none", "cnsa2"))
        self.assertNotIn("RESIDUE", env)

    def test_allowlist_comes_from_the_evidence_copy(self):
        allow = os.path.join(self.tmp, "allow.json")
        shutil.copy(PROOF / "examples" / "allowlist" / "unconverted.json", allow)
        ev = os.path.join(self.tmp, "ev-allow")
        r, _, _ = prove.run(self.orig, self.fixed, prove.Params({"ALLOW": allow, "RECON": "none"}), ev, self.cache, quiet=True)
        self.assertEqual(r["allowlist"]["file"], "artifacts/allow-list.json")
        os.remove(allow)  # 원래 경로가 사라지거나 바뀌어도 증적 안 사본으로 되살린다
        out = os.path.join(self.tmp, "ev-allow-cnsa2")
        ok, line, _ = rj.rejudge(ev, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertTrue(ok, line)
        with open(os.path.join(out, "receipt.json"), encoding="utf-8") as f:
            new = json.load(f)
        self.assertEqual(new["allowlist"]["file_sha256"], r["allowlist"]["file_sha256"])
        self.assertEqual(new["allowlist"]["top_digest"], r["allowlist"]["top_digest"])
        self.assertTrue(os.path.realpath(new["params"]["allow"]).startswith(os.path.realpath(ev)))

    def test_zip_links_need_the_checked_original_zip(self):
        zdir = os.path.join(self.tmp, "zips")
        os.makedirs(zdir)
        zo, zf = os.path.join(zdir, "orig.zip"), os.path.join(zdir, "fixed.zip")
        for name, src in ((zo, CLASSIC), (zf, PQC)):
            with zipfile.ZipFile(name, "w") as z:
                for dp, _, fns in os.walk(src):
                    for fn in fns:
                        full = os.path.join(dp, fn)
                        z.write(full, os.path.join("app", os.path.relpath(full, src)))
                info = zipfile.ZipInfo("app/outside-link")
                info.external_attr = 0o120777 << 16
                z.writestr(info, "../../outside")
        ev = os.path.join(self.tmp, "ev-zip")
        old, _, _ = prove.run(zo, zf, prove.Params({"ALLOW": "none", "RECON": "none"}), ev, self.cache, quiet=True)
        self.assertTrue(any("outside-link" in s for s in old["inputs"]["orig"]["skipped"]), old["inputs"]["orig"]["skipped"])
        out = os.path.join(self.tmp, "ev-zip-cnsa2")
        ok, line, _ = rj.rejudge(ev, "cnsa2", out, quiet=True, cache=self.cache)
        self.assertTrue(ok, line)
        with open(os.path.join(out, "receipt.json"), encoding="utf-8") as f:
            new = json.load(f)
        for side in ("orig", "fixed"):
            self.assertEqual(new["inputs"][side]["skipped"], old["inputs"][side]["skipped"])
            self.assertEqual(new["inputs"][side]["tree_sha256"], old["inputs"][side]["tree_sha256"])
        statuses = lambda x: {c["id"]: c["status"] for c in x["checks"]}  # noqa: E731
        self.assertEqual(statuses(new)["a-input"], statuses(old)["a-input"])
        # 원래 zip 이 바뀌면 풀어 둔 사본만으로 판정하지 않는다
        with zipfile.ZipFile(zo, "a") as z:
            z.writestr("app/more.txt", "x")
        ok, line, _ = rj.rejudge(ev, "cnsa2", os.path.join(self.tmp, "ev-zip-2"), quiet=True, cache=self.cache)
        self.assertFalse(ok, line)
        self.assertIn("zip", line)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "ev-zip-2")))

    def test_receipt_control_chars_are_escaped_on_one_line(self):
        base = json.loads(pathlib.Path(self.evidence, "receipt.json").read_text(encoding="utf-8"))
        bad = json.loads(json.dumps(base))
        bad["params"]["profile"] = "nist-cat3\nforged"
        real = rj.load_receipt
        rj.load_receipt = lambda folder: bad
        out = os.path.join(self.tmp, "escaped-profile")
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
        finally:
            rj.load_receipt = real
            shutil.rmtree(out, ignore_errors=True)
        self.assertTrue(ok, line)
        self.assertNotIn("\n", line)
        self.assertIn("\\n", line)
        bad_path = json.loads(json.dumps(base))
        bad_path["inputs"]["orig"]["path"] = "bad\npath"
        rj.load_receipt = lambda folder: bad_path
        out2 = os.path.join(self.tmp, "escaped-path")
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out2, quiet=True, cache={})
        finally:
            rj.load_receipt = real
            shutil.rmtree(out2, ignore_errors=True)
        self.assertFalse(ok, line)
        self.assertNotIn("\n", line)
        self.assertIn("\\n", line)

    def test_nul_out_skips_the_folder_and_keeps_the_batch(self):
        bad_out = os.path.join(self.tmp, "bad\x00out")
        code, text = self._main(self.evidence, self.evidence, "--profile", "cnsa2", "--out", bad_out)
        self.assertEqual(code, 1, text)
        self.assertEqual(text.count("건너뜀"), 2, text)

    def test_exit3_names_the_undecided_check(self):
        real = prove.run
        seen = {}

        def with_undecided(*a, **k):
            receipt, code, out = real(*a, **k)
            first = receipt["checks"][0]
            first["status"] = "undecided"
            seen["id"] = first["id"]
            return receipt, 3, out

        out = os.path.join(self.tmp, "undecided-out")
        prove.run = with_undecided
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
        finally:
            prove.run = real
            shutil.rmtree(out, ignore_errors=True)
        self.assertFalse(ok, line)
        self.assertIn(seen["id"], line)
        self.assertIn("미판정 검사", line)
        self.assertFalse(os.path.exists(out))

    def test_receipt_refuses_systems_exclude_and_impl(self):
        base = json.loads(pathlib.Path(self.evidence, "receipt.json").read_text(encoding="utf-8"))
        r = json.loads(json.dumps(base))
        r["params"]["systems"] = "systems.json"
        with self.assertRaises(ValueError) as cm:
            rj.params_env(self.evidence, r, "cnsa2")
        self.assertIn("SYSTEMS", str(cm.exception))
        r = json.loads(json.dumps(base))
        r["params"]["exclude"] = ["bad glob"]
        with self.assertRaises(ValueError) as cm:
            rj.params_env(self.evidence, r, "cnsa2")
        self.assertIn("EXCLUDE", str(cm.exception))
        orig, fixed, why, keep = rj.check_trees(self.evidence, {"params": {"mode": "impl"}})
        self.assertIsNone(orig)
        self.assertIsNone(fixed)
        self.assertIn("impl", why)
        self.assertEqual(keep, [])

    def test_real_golden_format1_and_format2_folders_stop_at_missing_input_path(self):
        for name in ("f1-public-a", "f2-v0.1.0"):
            with self.subTest(fixture=name):
                d = os.path.join(self.tmp, "golden-" + name)
                shutil.copytree(PROOF / "tests" / "golden" / "evidence" / name, d)
                out = os.path.join(self.tmp, "golden-" + name + "-out")
                ok, line, _ = rj.rejudge(d, "cnsa2", out, quiet=True, cache={})
                self.assertFalse(ok, line)
                self.assertIn("입력 경로가 없다", line)
                self.assertFalse(os.path.exists(out))

    def test_line_prints_both_ruleset_numbers_when_they_differ(self):
        base = json.loads(pathlib.Path(self.evidence, "receipt.json").read_text(encoding="utf-8"))
        base["ruleset_version"] = "1"
        real = rj.load_receipt
        rj.load_receipt = lambda folder: base
        out = os.path.join(self.tmp, "old-ruleset-out")
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
        finally:
            rj.load_receipt = real
            shutil.rmtree(out, ignore_errors=True)
        self.assertTrue(ok, line)
        self.assertRegex(line, r"\[ruleset 1 → \d+\]")

    def test_tree_changed_during_the_run_is_skipped(self):
        late = os.path.join(self.fixed, "late-during.java")
        out = os.path.join(self.tmp, "late-during-out")
        real = prove.run

        def run_then_add(*a, **k):
            result = real(*a, **k)
            pathlib.Path(late).write_text("class Late {}\n", encoding="utf-8")
            return result

        prove.run = run_then_add
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
        finally:
            prove.run = real
            if os.path.exists(late):
                os.remove(late)
            shutil.rmtree(out, ignore_errors=True)
        self.assertFalse(ok, line)
        self.assertIn("바뀌었다", line)
        self.assertFalse(os.path.exists(out))

    def test_zip_changed_during_the_run_is_skipped(self):
        zdir = os.path.join(self.tmp, "zips-during")
        os.makedirs(zdir)
        zo, zf = os.path.join(zdir, "orig.zip"), os.path.join(zdir, "fixed.zip")
        for name, src in ((zo, CLASSIC), (zf, PQC)):
            with zipfile.ZipFile(name, "w") as z:
                for dp, _, fns in os.walk(src):
                    for fn in fns:
                        full = os.path.join(dp, fn)
                        z.write(full, os.path.join("app", os.path.relpath(full, src)))
        ev = os.path.join(self.tmp, "ev-zip-during")
        prove.run(zo, zf, prove.Params({"ALLOW": "none", "RECON": "none"}), ev, {}, quiet=True)
        out = os.path.join(self.tmp, "ev-zip-during-out")
        real = prove.run

        def run_then_touch_zip(*a, **k):
            result = real(*a, **k)
            with zipfile.ZipFile(zo, "a") as z:
                z.writestr("app/more.txt", "x")
            return result

        prove.run = run_then_touch_zip
        try:
            ok, line, _ = rj.rejudge(ev, "cnsa2", out, quiet=True, cache={})
        finally:
            prove.run = real
            shutil.rmtree(out, ignore_errors=True)
            shutil.rmtree(ev, ignore_errors=True)
            shutil.rmtree(zdir, ignore_errors=True)
        self.assertFalse(ok, line)
        self.assertIn("zip", line)
        self.assertIn("바뀌었다", line)
        self.assertFalse(os.path.exists(out))

    def test_default_out_is_placed_outside_input_tree(self):
        old = os.getcwd()
        out = None
        try:
            os.chdir(self.fixed)
            code, text = self._main(self.evidence, "--profile", "cnsa2")
            lines = [x for x in text.splitlines() if x.strip()]
            self.assertEqual(code, 0, text)
            self.assertEqual(len(lines), 1, text)
            out = lines[0].rsplit("  ", 1)[-1]
            self.assertFalse(prove.within(out, self.fixed))
        finally:
            os.chdir(old)
            if out:
                shutil.rmtree(out, ignore_errors=True)

    def test_zip_root_must_stay_under_in(self):
        # in/../../x 처럼 startswith("in/") 만 통과하는 root 는 거부한다
        ev = os.path.join(self.tmp, "fake-ev")
        os.makedirs(os.path.join(ev, "in"), exist_ok=True)
        outside = os.path.join(self.tmp, "outside-tree")
        os.makedirs(outside, exist_ok=True)
        for root in ("in/../../outside-tree", "in/../x", "elsewhere"):
            inp = {"kind": "zip", "root": root, "path": "", "zip_sha256": "0" * 64}
            tree, run_in, why = rj.tree_path(ev, inp, "orig")
            self.assertIsNone(tree, root)
            self.assertTrue(why and "in/" in why, why)
        shutil.rmtree(ev, ignore_errors=True)
        shutil.rmtree(outside, ignore_errors=True)

    def test_zip_root_must_be_under_real_in_folder(self):
        # 증적 안에 있지만 in/ 아래가 아닌 실제 폴더와, 밖을 가리키는 in 링크는 거부한다
        ev = os.path.join(self.tmp, "existing-ev")
        os.makedirs(os.path.join(ev, "in"), exist_ok=True)
        os.makedirs(os.path.join(ev, "artifacts"), exist_ok=True)
        inp = {"kind": "zip", "root": "in/../artifacts", "path": "", "zip_sha256": "0" * 64}
        tree, run_in, why = rj.tree_path(ev, inp, "orig")
        self.assertIsNone(tree)
        self.assertTrue(why and "in/" in why, why)
        outside = os.path.join(self.tmp, "linked-outside")
        os.makedirs(os.path.join(outside, "app"), exist_ok=True)
        ev_link = os.path.join(self.tmp, "link-ev")
        os.makedirs(ev_link)
        os.symlink(outside, os.path.join(ev_link, "in"))
        inp = {"kind": "zip", "root": "in/app", "path": "", "zip_sha256": "0" * 64}
        tree, run_in, why = rj.tree_path(ev_link, inp, "orig")
        self.assertIsNone(tree)
        self.assertTrue(why and "in/" in why, why)
        shutil.rmtree(ev, ignore_errors=True)
        shutil.rmtree(outside, ignore_errors=True)
        shutil.rmtree(ev_link, ignore_errors=True)

    def test_pass_with_pending_review_prints_the_note(self):
        out = os.path.join(self.tmp, "pending-note-out")
        real = prove.run
        seen = {}

        def with_pending(*a, **k):
            r, code, dest = real(*a, **k)
            r["verdict"] = "pass"
            r["allowlist"]["unreviewed"] = 2
            seen["note"] = rj.rc.pending_note(r, en=True)
            return r, code, dest

        prove.run = with_pending
        try:
            ok, line, _ = rj.rejudge(self.evidence, "cnsa2", out, quiet=True, cache={})
        finally:
            prove.run = real
            shutil.rmtree(out, ignore_errors=True)
        self.assertTrue(ok, line)
        self.assertEqual(seen["note"], "2 allowed entries not yet reviewed by a person")
        self.assertIn(f"cnsa2 pass ({seen['note']})", line)

    def test_control_and_direction_chars_are_escaped_on_one_line(self):
        self.assertNotIn("\u2028", rj._safe("a\u2028b"))
        for ch in ("\u202a", "\u202e", "\u2066", "\u2069", "\u200f", "\ufeff"):
            self.assertEqual(rj._safe("a" + ch + "b"), "a" + repr(ch)[1:-1] + "b")

    def test_unknown_profile_is_a_usage_error(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            rj.main([self.evidence, "--profile", "nope"])
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("PROFILE", err.getvalue())

    def test_nul_in_receipt_path_does_not_hide_the_next_guard(self):
        # inputs.orig.path 에 NUL 이 있어도 그 폴더의 inputs.fixed.path 보호는 살아 있어야 한다
        ev_mod = os.path.join(self.tmp, "ev-nul")
        shutil.copytree(self.evidence, ev_mod)
        base = json.loads(pathlib.Path(self.evidence, "receipt.json").read_text(encoding="utf-8"))
        bad = json.loads(json.dumps(base))
        bad["inputs"]["orig"]["path"] = self.orig + "\x00x"
        bad["inputs"]["fixed"]["path"] = self.fixed
        real = rj.load_receipt
        rj.load_receipt = lambda folder: bad if os.path.abspath(folder) == ev_mod else real(folder)
        target = os.path.join(self.fixed, "new-nul")
        try:
            code, text = self._main(ev_mod, self.evidence, "--profile", "cnsa2", "--out", target)
        finally:
            rj.load_receipt = real
            shutil.rmtree(target, ignore_errors=True)
            shutil.rmtree(target + ".in", ignore_errors=True)
            shutil.rmtree(ev_mod, ignore_errors=True)
        self.assertEqual(code, 2, text)
        self.assertIn("멈춘다", text)
        self.assertFalse(os.path.exists(target))

    def test_default_out_stays_outside_every_evidence_folder_in_the_batch(self):
        ev_a = os.path.join(self.tmp, "ev-default-a")
        ev_b = os.path.join(self.tmp, "ev-default-b")
        shutil.copytree(self.evidence, ev_a)
        shutil.copytree(self.evidence, ev_b)
        old = os.getcwd()
        made = []
        try:
            os.chdir(ev_a)
            code, text = self._main(ev_a, "--profile", "cnsa2")
            lines = [x for x in text.splitlines() if x.strip()]
            self.assertEqual(code, 0, text)
            self.assertEqual(len(lines), 1, text)
            out_a = lines[0].rsplit("  ", 1)[-1]
            made.append(out_a)
            self.assertFalse(prove.within(out_a, ev_a))
            os.chdir(ev_b)
            code, text = self._main(ev_a, ev_b, "--profile", "cnsa2")
            lines = [x for x in text.splitlines() if x.strip()]
            self.assertEqual(code, 0, text)
            self.assertEqual(len(lines), 2, text)
            for line in lines:
                out = line.rsplit("  ", 1)[-1]
                made.append(out)
                self.assertFalse(prove.within(out, ev_a), line)
                self.assertFalse(prove.within(out, ev_b), line)
        finally:
            os.chdir(old)
            for p in made:
                shutil.rmtree(p, ignore_errors=True)
                shutil.rmtree(p + ".in", ignore_errors=True)
            shutil.rmtree(ev_a, ignore_errors=True)
            shutil.rmtree(ev_b, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
