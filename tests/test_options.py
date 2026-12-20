"""0.2.0 의 새 설정과 종료 코드: FAIL_ON_REVIEW·EXPECT_FROM(교차 리뷰 X30), 도구 오류 종료 4(X62), 허용 항목 만료·결재 번호·
모르는 칸(X31), REVIEW_MAX_AGE_DAYS, 크기 한도 기록(X56), 열지 못한 키 자료와 REQUIRE_RESOLVED(X27).
examples/ 를 임시 폴더에 복사해 prove.run 을 돌리고, 증적을 --verify 와 같은 식으로 다시 맞춰 본다."""
import contextlib
import datetime
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import allowlist as al  # noqa: E402
from pqlite import receipt as rc  # noqa: E402

CLASSIC = str(PROOF / "examples" / "classic")
PQC = str(PROOF / "examples" / "pqc")
SEALER = "src/main/java/demo/sealer/Sealer.java"


def st(r):
    return {c["id"]: c["status"] for c in r["checks"]}


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Runs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-options-")
        cls.cache = {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def tree(self, name, files, base=PQC):
        d = os.path.join(self.tmp, name)
        shutil.copytree(base, d)
        for rel, text in files.items():
            p = pathlib.Path(d, rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(text, bytes):
                p.write_bytes(text)
            else:
                p.write_text(text, encoding="utf-8")
        return d

    def run_(self, name, fixed, orig=CLASSIC, **env):
        e = {"EXPECT": "kem,sig", "ALLOW": "none", "RECON": "none"}
        e.update(env)
        out = os.path.join(self.tmp, "out-" + name)
        r, code, lines = prove.run(orig, fixed, prove.Params(e), out, self.cache, quiet=True)
        bad = [w for ok, w in rc.verify(out) if not ok]
        self.assertEqual(bad, [], f"{name}: the evidence does not re-verify")
        return r, code, lines

    def test_fail_on_review_gives_exit_5_and_keeps_the_verdict(self):
        fx = self.tree("review", {"vendor/acme/key.go": 'package acme\nimport "crypto/rsa"\nvar _ = rsa.GenerateKey\n'})
        r, code, lines = self.run_("review", fx)
        self.assertEqual((r["verdict"], code, st(r)["a-input"]), ("pass", 0, "review"))
        verdict = next(x for x in lines if x.startswith("VERDICT="))
        self.assertIn("needs review: a-input", verdict)
        r, code, _ = self.run_("review-strict", fx, FAIL_ON_REVIEW="1")
        self.assertEqual((r["verdict"], code, r["params"]["fail_on_review"]), ("pass", prove.EXIT_REVIEW, True))
        _, code, _ = self.run_("clean-strict", PQC, FAIL_ON_REVIEW="1")
        self.assertEqual(code, 0)

    def test_expect_from_api_does_not_count_bare_constants(self):
        hollow = ("package demo.sealer;\n\nfinal class Sealer {\n    private static final String KEM_KEYS = \"ML-KEM-768\";\n"
                  "    private static final String SIGNING_KEYS = \"ML-DSA-65\";\n}\n")
        fx = self.tree("hollow", {SEALER: hollow})
        os.remove(os.path.join(fx, "tools", "sign_manifest.py"))
        # Known limit: Go crypto/mlkem CBOM rows carry no size, so api mode counts 0 here. Fixing that makes this assert fail.
        r, _, _ = self.run_("hollow-go-api", fx, EXPECT_FROM="api")
        self.assertIn("API E-MLKEM768·E-MLKEM1024 0곳", next(c for c in r["checks"] if c["id"] == "c-expect")["actual"])
        os.remove(os.path.join(fx, "tools", "seal_key.go"))
        r, _, _ = self.run_("hollow-names", fx)
        self.assertEqual(st(r)["c-expect"], "pass")
        r, _, _ = self.run_("hollow-api", fx, EXPECT_FROM="api")
        self.assertEqual(st(r)["c-expect"], "fail")
        self.assertIn("API E-MLKEM768·E-MLKEM1024 0곳", next(c for c in r["checks"] if c["id"] == "c-expect")["actual"])
        self.assertEqual(r["params"]["expect_from"], "api")
        r, _, _ = self.run_("pqc-api", PQC, EXPECT_FROM="api")
        self.assertEqual(st(r)["c-expect"], "pass", next(c for c in r["checks"] if c["id"] == "c-expect"))

    def test_check_mode_judges_one_tree(self):
        out = os.path.join(self.tmp, "out-check-pqc")
        r, code, lines = prove.run(PQC, PQC, prove.Params({"ALLOW": "none", "RECON": "none"}, mode="check"), out, self.cache, quiet=True)
        self.assertEqual((r["verdict"], code, r["params"]["mode"]), ("pass", 0, "check"))
        self.assertEqual((st(r)["a-input"], st(r)["b-weakening"], st(r)["r-review"]), ("na", "na", "na"))
        self.assertEqual([w for ok, w in rc.verify(out) if not ok], [])
        out = os.path.join(self.tmp, "out-check-classic")
        r, code, _ = prove.run(CLASSIC, CLASSIC, prove.Params({"ALLOW": "none", "RECON": "none"}, mode="check"), out, self.cache,
                               quiet=True)
        self.assertEqual((r["verdict"], code, st(r)["a-cbom"], st(r)["c-classic"]), ("fail", 1, "fail", "fail"))
        r, code, _ = self.run_("pair-same", PQC, orig=PQC)
        self.assertEqual((r["verdict"], st(r)["a-input"]), ("undecided", "undecided"))

    def test_check_mode_code_link_outside_the_tree_is_undecided(self):
        ext = os.path.join(self.tmp, "outside-ext")
        os.makedirs(ext, exist_ok=True)
        pathlib.Path(ext, "Rsa.java").write_text('class Rsa { Object k = java.security.KeyPairGenerator.getInstance("RSA"); }\n',
                                                 encoding="utf-8")
        fx = self.tree("check-link", {})
        os.symlink(ext, os.path.join(fx, "src", "ext"))
        base = {"ALLOW": "none", "RECON": "none"}
        out = os.path.join(self.tmp, "out-check-link")
        r, code, lines = prove.run(fx, fx, prove.Params(base, mode="check"), out, self.cache, quiet=True)
        self.assertEqual((r["verdict"], code, st(r)["a-input"]), ("undecided", 3, "undecided"))
        self.assertIn("src/ext", next(c for c in r["checks"] if c["id"] == "a-input")["actual"])
        self.assertEqual([w for ok, w in rc.verify(out) if not ok], [])
        out = os.path.join(self.tmp, "out-check-link-strict")
        r, code, _ = prove.run(fx, fx, prove.Params(dict(base, REQUIRE_REVIEW="1"), mode="check"), out, self.cache, quiet=True)
        self.assertEqual((r["verdict"], code, st(r)["a-input"]), ("fail", 1, "fail"))

    def test_inventory_default_folder_name_keeps_the_working_folder(self):
        # The cwd name contains 'proof-' on purpose: only the result folder name may change, and no sibling folder is made.
        cwd = os.path.join(self.tmp, "pqproof-demo")
        os.makedirs(cwd, exist_ok=True)
        here = os.getcwd()
        try:
            os.chdir(cwd)
            with mock.patch.object(prove.time, "strftime", return_value="20261119-000000"):
                got = prove.default_out(CLASSIC, "inventory")
                self.assertEqual(os.path.basename(prove.default_out(CLASSIC)), "proof-out-20261119-000000")
                os.makedirs(got)
                self.assertEqual(prove.default_out(CLASSIC, "inventory"), got + "-2")
        finally:
            os.chdir(here)
        self.assertEqual(os.path.realpath(os.path.dirname(got)), os.path.realpath(cwd))
        self.assertEqual(os.path.basename(got), "inventory-out-20261119-000000")

    def test_inventory_has_no_verdict(self):
        out = os.path.join(self.tmp, "out-inv")
        s, code = prove.inventory(CLASSIC, prove.Params({}), out, quiet=True)
        self.assertEqual(code, 0)
        self.assertNotIn("verdict", s)
        doc = json.loads(pathlib.Path(out, "inventory.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["format"], "pqproof inventory 1")
        self.assertGreater(doc["cbom"]["blocking"], 0)
        self.assertGreater(doc["classic_code_lines"], 0)
        self.assertEqual(doc["ruleset_version"], prove.ver.ruleset_history()[0])
        self.assertTrue(pathlib.Path(out, "tables", "cbom.csv").is_file())
        with mock.patch("sys.stderr"):
            self.assertEqual(prove.main(["--inventory"]), 2)
            self.assertEqual(prove.main(["--check", PQC, PQC]), 2)

    def test_runs_from_inside_the_tree_do_not_read_their_own_output(self):
        # The scanners walk the tree on disk while the run writes, so a result folder inside it was read as code: check failed on
        # the pqc example and inventory grew on every run.
        d = self.tree("selfscan", {})
        here = os.getcwd()
        params = {"ALLOW": "none", "RECON": "none"}
        try:
            os.chdir(d)
            before = set(os.listdir(self.tmp))
            runs = [prove.inventory(".", prove.Params(params), quiet=True)[0] for _ in range(2)]
            checks = [prove.run(".", ".", prove.Params(params, mode="check"), None, None, quiet=True)[:2] for _ in range(2)]
        finally:
            os.chdir(here)
        made = sorted(set(os.listdir(self.tmp)) - before)
        self.assertEqual([n.split("-out-")[0] for n in made], ["inventory", "inventory", "proof", "proof"])
        self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(PQC)), "nothing may be written inside the tree")
        self.assertEqual(runs[0]["cbom"], runs[1]["cbom"])
        self.assertEqual(runs[0]["classic_code_lines"], runs[1]["classic_code_lines"])
        self.assertEqual([(r["verdict"], code) for r, code in checks], [("pass", 0), ("pass", 0)])

    def test_output_folder_inside_a_checked_tree_is_refused(self):
        d = self.tree("selfscan-out", {})
        with self.assertRaises(prove.UsageError):
            prove.inventory(d, prove.Params({}), os.path.join(d, "out"), quiet=True)
        with self.assertRaises(prove.UsageError):
            prove.run(CLASSIC, d, prove.Params({}), os.path.join(d, "sub", "out"), quiet=True)
        self.assertFalse(os.path.exists(os.path.join(d, "out")) or os.path.exists(os.path.join(d, "sub")))
        # The <W>/orig convention puts the folder under <W>/evidence, unless <W> itself is the tree being checked.
        w = os.path.join(self.tmp, "selfscan-w")
        os.makedirs(os.path.join(w, "evidence"))
        shutil.copytree(CLASSIC, os.path.join(w, "orig"))
        o = os.path.join(w, "orig")
        self.assertEqual(os.path.dirname(prove.default_out(o, trees=(o, PQC))), os.path.join(w, "evidence"))
        moved = prove.default_out(o, trees=(o, w))
        self.assertEqual(os.path.realpath(os.path.dirname(moved)), os.path.realpath(self.tmp))
        self.assertTrue(os.path.basename(moved).startswith("proof-out-"), moved)

    def test_earlier_output_folders_are_named_but_still_read(self):
        # Skipping a folder by its name would let anyone hide code under that name, so earlier results are only named.
        files = [("proof-out-20261201-101010/receipt.json", "", 0), ("proof-out-20261201-101010/README.txt", "", 0),
                 ("a/inventory-out-20261201-101010-2/inventory.json", "", 0), ("src/proof-out-x/receipt.json", "", 0),
                 ("b/proof-out-20261201-101010-/receipt.json", "", 0), ("w/evidence/proof-20261201-101010/receipt.json", "", 0),
                 ("w/notes/proof-20261201-101010/receipt.json", "", 0)]
        found = prove.earlier_outputs(files)
        self.assertEqual(found, ["a/inventory-out-20261201-101010-2", "proof-out-20261201-101010", "w/evidence/proof-20261201-101010"])
        self.assertIn("proof-out-20261201-101010", prove.earlier_out_line(found, True))
        self.assertIsNone(prove.earlier_out_line([], False))
        old = "proof-out-20261201-101010"
        d = self.tree("selfscan-old", {f"{old}/receipt.json": "{}\n",
                                       f"{old}/artifacts/k.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                                                "k = rsa.generate_private_key(65537, 2048)\n"})
        base = prove.inventory(PQC, prove.Params({}), os.path.join(self.tmp, "out-old-base"), quiet=True)[0]
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            got = prove.inventory(d, prove.Params({}), os.path.join(self.tmp, "out-old"))[0]
        self.assertGreater(got["classic_code_lines"], base["classic_code_lines"])
        self.assertIn(f"이전 PQ-Proof 결과 폴더와 이름이 같은 폴더가 트리 안에 있고, 코드로 읽는다: {old}", err.getvalue())

    def test_output_folder_edges(self):
        with self.assertRaises(prove.UsageError):
            prove.out_inside_tree(os.path.join(self.tmp, "x"), (os.sep,))
        with self.assertRaises(prove.UsageError):
            prove.default_out(CLASSIC, "inventory", trees=(os.sep,))
        d = self.tree("edges", {})
        link = os.path.join(self.tmp, "edges-link")
        os.symlink(d, link)
        self.assertTrue(prove.within(os.path.join(link, "out", "deeper"), d))
        self.assertFalse(prove.within(os.path.join(self.tmp, "edges-sibling"), d))
        ro = os.path.join(self.tmp, "edges-ro")
        os.makedirs(ro)
        os.chmod(ro, 0o555)
        try:
            if os.geteuid() != 0:  # root ignores the mode bits
                with self.assertRaises(prove.UsageError):
                    prove.make_out(os.path.join(ro, "out"))
            os.makedirs(os.path.join(self.tmp, "edges-made"))
            with self.assertRaises(prove.UsageError):
                prove.make_out(os.path.join(self.tmp, "edges-made"))
        finally:
            os.chmod(ro, 0o755)

    def failing_scan(self, marker):
        """A CBOM_SCAN that exits 2 on a tree holding `marker` and runs the real scanner on the others."""
        stub = os.path.join(self.tmp, f"cbom-stub-{marker}.sh")
        pathlib.Path(stub).write_text(f'#!/bin/sh\n[ -e "$1/{marker}" ] && exit 2\nexec bash "{prove.CBOM_SCAN}" "$@"\n')
        return stub

    def copy_with(self, src, name, marker):
        d = os.path.join(self.tmp, name)
        shutil.copytree(src, d)
        pathlib.Path(d, marker).write_text("x\n")
        return d

    def test_a_failed_scan_of_the_original_leaves_a_cbom_open(self):
        # a failed original scan hides deleted files and allowlist hits, so a-cbom cannot pass on the converted side alone
        orig = self.copy_with(CLASSIC, "orig-failscan", "FAILSCAN")
        r, _, _ = prove.run(orig, PQC, prove.Params({"ALLOW": "none", "RECON": "none", "CBOM_SCAN": self.failing_scan("FAILSCAN")}),
                            os.path.join(self.tmp, "out-failscan"), None, quiet=True)
        st = {c["id"]: c for c in r["checks"]}
        self.assertEqual(st["a-cbom"]["status"], "undecided", st["a-cbom"])
        self.assertIn("원본 cbom-scan 실패", st["a-cbom"]["actual"])
        self.assertFalse(r["cbom"]["orig"]["cbom_scan_ok"])
        bad = json.loads(json.dumps(r))
        next(c for c in bad["checks"] if c["id"] == "a-cbom")["status"] = "pass"
        self.assertIn("a-cbom is pass, but cbom.orig.cbom_scan_ok is false", rc.consistency(bad))

    def test_inventory_of_key_files_only_is_complete(self):
        # residue.sh has nothing to read in a tree of key files; that is not a failed scan
        tree = os.path.join(self.tmp, "keys-only")
        os.makedirs(tree)
        # a stored key: the LibreSSL openssl of the macOS CI step cannot generate X25519
        shutil.copy(PROOF / "tests/golden/evidence/f4-v0.12.0-tls/artifacts/tls/ref/key.pem", os.path.join(tree, "k.key"))
        s, code = prove.inventory(tree, prove.Params({}), os.path.join(self.tmp, "out-keys-only"), quiet=True)
        self.assertEqual(code, 0)
        self.assertTrue(s["cbom"]["cbom_scan_ok"])

    def test_inventory_after_a_failed_residue_is_not_complete(self):
        stub = os.path.join(self.tmp, "residue-fail.sh")
        pathlib.Path(stub).write_text('#!/bin/sh\necho "residue: the file list was lost (0 of 1)" >&2\nexit 2\n')
        s, code = prove.inventory(CLASSIC, prove.Params({"RESIDUE": stub}), os.path.join(self.tmp, "out-res-fail"), quiet=True)
        self.assertEqual(code, 3)
        self.assertIsNone(s["classic_code_lines"])

    def test_check_mode_names_a_failed_scan(self):
        # check mode scans the tree twice; whichever scan fails, a-cbom says why it is open
        count = os.path.join(self.tmp, "scan-count")
        stub = os.path.join(self.tmp, "cbom-stub-first.sh")
        pathlib.Path(stub).write_text(f'#!/bin/sh\nif [ ! -e "{count}" ]; then : > "{count}"; exit 2; fi\nexec bash "{prove.CBOM_SCAN}" "$@"\n')
        r, code, _ = prove.run(PQC, PQC, prove.Params({"ALLOW": "none", "RECON": "none", "CBOM_SCAN": stub}, mode="check"),
                               os.path.join(self.tmp, "out-check-fail"), None, quiet=True)
        st = {c["id"]: c for c in r["checks"]}
        self.assertEqual((st["a-cbom"]["status"], code), ("undecided", 3))
        self.assertIn("cbom-scan 실패", st["a-cbom"]["actual"])
        self.assertNotIn("원본 cbom-scan 실패", st["a-cbom"]["actual"])

    def test_api_expect_is_open_when_the_scan_failed(self):
        # only cbom-scan reads Node key generation, so with EXPECT_FROM=api a failed scan finds no ML-KEM or ML-DSA call
        orig, fixed = os.path.join(self.tmp, "node-orig"), os.path.join(self.tmp, "node-fixed")
        for d, alg in ((orig, ("rsa", "rsa")), (fixed, ("ml-kem-768", "ml-dsa-65"))):
            os.makedirs(d)
            pathlib.Path(d, "keys.js").write_text(f"const crypto = require('crypto');\nconst a = crypto.generateKeyPairSync('{alg[0]}');\n"
                                                  f"const b = crypto.generateKeyPairSync('{alg[1]}');\n")
            pathlib.Path(d, "util.js").write_text("module.exports = {};\n")
        pathlib.Path(fixed, "FAILSCAN2").write_text("x\n")
        r, _, _ = prove.run(orig, fixed, prove.Params({"ALLOW": "none", "RECON": "none", "EXPECT_FROM": "api",
                                                          "CBOM_SCAN": self.failing_scan("FAILSCAN2")}),
                            os.path.join(self.tmp, "out-failscan2"), None, quiet=True)
        st = {c["id"]: c["status"] for c in r["checks"]}
        self.assertEqual((st["a-cbom"], st["c-expect"]), ("undecided", "undecided"), st)

    def test_inventory_after_a_failed_scan_is_not_complete(self):
        tree = self.copy_with(CLASSIC, "inv-failscan", "FAILSCAN3")
        s, code = prove.inventory(tree, prove.Params({"CBOM_SCAN": self.failing_scan("FAILSCAN3")}),
                                  os.path.join(self.tmp, "out-inv-failscan"), quiet=True)
        self.assertEqual(code, 3)
        self.assertFalse(s["cbom"]["cbom_scan_ok"])

    def test_readme_in_the_result_folder_is_checked(self):
        out = os.path.join(self.tmp, "out-readme")
        r, _, _ = prove.run(CLASSIC, PQC, prove.Params({"ALLOW": "none", "RECON": "none"}), out, self.cache, quiet=True)
        text = pathlib.Path(out, "README.txt").read_text(encoding="utf-8")
        self.assertIn(r["receipt_id"], text)
        self.assertIn("--verify " + out, text)
        self.assertTrue(all(ok for ok, _ in rc.verify(out)))
        pathlib.Path(out, "README.txt").write_text(text + "note\n", encoding="utf-8")
        self.assertIn((False, "README.txt differs from this receipt"), rc.verify(out))
        os.remove(os.path.join(out, "README.txt"))
        self.assertTrue(any(not ok and w.startswith("README.txt cannot be read") for ok, w in rc.verify(out)))

    def test_unexpected_exception_is_exit_4(self):
        with mock.patch.object(prove, "run", side_effect=RuntimeError("boom")), mock.patch("sys.stderr"):
            self.assertEqual(prove.main([CLASSIC, PQC]), prove.EXIT_TOOL_ERROR)
        with mock.patch.object(rc, "verify", side_effect=RuntimeError("boom")), mock.patch("sys.stderr"), mock.patch("sys.stdout"):
            d = os.path.join(self.tmp, "fake-out")
            os.makedirs(d, exist_ok=True)
            pathlib.Path(d, "receipt.json").write_text("{}", encoding="utf-8")
            self.assertEqual(rc.main(["verify", d]), 4)

    def test_oversize_code_file_needs_review_and_the_limit_is_a_setting(self):
        big = "// padding\n" * 100_000 + 'class Big { Object k = java.security.KeyPairGenerator.getInstance("RSA"); }\n'
        fx = self.tree("big", {"src/main/java/demo/sealer/Big.java": big})
        r, _, _ = self.run_("big", fx)
        self.assertEqual(st(r)["a-input"], "review")
        self.assertTrue(r["inputs"]["fixed"]["oversize"][0].startswith("src/main/java/demo/sealer/Big.java ("))
        self.assertEqual(r["params"]["max_file_bytes"], 1 << 20)
        self.assertEqual(st(r)["c-classic"], "fail")  # residue.sh still reads files over the size limit
        r, _, _ = self.run_("big-limit", fx, MAX_FILE_MIB="2")
        self.assertEqual(r["inputs"]["fixed"]["oversize"], [])
        self.assertEqual(r["params"]["max_file_bytes"], 2 << 20)
        with self.assertRaises(prove.UsageError):
            prove.Params({"MAX_FILE_MIB": "0"})

    def test_unresolved_key_material_needs_review_and_fails_with_require_resolved(self):
        enc = ("-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + "MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI" * 2 + "\n"
               "-----END ENCRYPTED PRIVATE KEY-----\n")
        fx = self.tree("enc", {"deploy/keys/server.key": enc})
        r, code, lines = self.run_("enc", fx)
        self.assertEqual((r["verdict"], st(r)["a-cbom"], r["cbom"]["fixed"]["unresolved"]), ("pass", "review", 1))
        self.assertIn("1 unresolved key or algorithm name", next(x for x in lines if x.startswith("VERDICT=")))
        r, code, _ = self.run_("enc-strict", fx, REQUIRE_RESOLVED="1")
        self.assertEqual((r["verdict"], code, st(r)["a-cbom"]), ("fail", 1, "fail"))

    def test_traced_pqc_check_rows_become_info(self):
        r, _, _ = self.run_("traced", PQC)
        self.assertEqual(r["cbom"]["fixed"]["check"], 0)
        self.assertEqual(r["cbom"]["fixed"]["unresolved"], 0)

    def allow(self, name, entries, top=None):
        data = dict(top or {}, unconverted=entries)
        p = os.path.join(self.tmp, f"{name}.json")
        pathlib.Path(p).write_text(json.dumps(data), encoding="utf-8")
        return p

    LEGACY_LINE = "src/main/java/demo/sealer/Old.java"
    OLD = ("package demo.sealer;\n\nfinal class Old {\n    static Object kf() throws Exception {\n"
           "        return java.security.KeyFactory.getInstance(\"RSA\");\n    }\n}\n")

    def exc_entry(self, **more):
        today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
        return dict({"where": self.LEGACY_LINE + ":5", "why": "a partner reads only RSA until its 2029 upgrade", "kind": "exception",
                     "reviewed_by": "j.kim", "reviewed_at": today}, **more)

    def test_exception_fields_are_kept_counted_and_do_not_change_the_verdict(self):
        """국정원 전환 가이드북 초안 G9(0.6.0): 예외 항목의 잔여 위험·보완통제·교체 계획."""
        fx = self.tree("exc", {self.LEGACY_LINE: self.OLD})
        r, _, _ = self.run_("exc", fx, ALLOW=self.allow("exc", [self.exc_entry(residual_risk="harvest now, decrypt later on one link",
                                                                               replacement_plan=7)]))
        ra = next(c for c in r["checks"] if c["id"] == "r-allow")
        self.assertEqual((r["verdict"], ra["status"], r["allowlist"]["entries"][0]["status"]), ("pass", "pass", "allowed"))
        self.assertIn("예외 항목 1건 중 잔여 위험·보완통제·교체 계획을 다 적은 것 0건", ra["actual"])
        w = r["allowlist"]["warnings"]
        self.assertTrue(any("compensating_control, replacement_plan 칸이 없다" in x for x in w), w)
        self.assertTrue(any("replacement_plan 가 비었거나 글이 아니거나" in x for x in w), w)
        full = self.exc_entry(residual_risk="harvest now, decrypt later on one link", compensating_control="link inside the VPN only",
                              replacement_plan="ML-KEM hybrid when the partner upgrades, 2029-06")
        r, _, _ = self.run_("exc-full", fx, ALLOW=self.allow("exc-full", [full]))
        ra = next(c for c in r["checks"] if c["id"] == "r-allow")
        self.assertIn("다 적은 것 1건", ra["actual"])
        self.assertFalse(any("칸이 없다" in x for x in r["allowlist"]["warnings"]))
        kept = json.loads(pathlib.Path(self.tmp, "out-exc-full", "artifacts", "allow-list.json").read_text(encoding="utf-8"))
        self.assertEqual(kept["unconverted"][0]["replacement_plan"], full["replacement_plan"])

    def test_expired_entry_needs_review_and_fails_under_require_review(self):
        fx = self.tree("expired", {self.LEGACY_LINE: self.OLD})
        today = datetime.datetime.now(datetime.timezone.utc).date()
        entry = {"where": self.LEGACY_LINE + ":5", "why": "reads records sealed before the switch", "kind": "fallback",
                 "reviewed_by": "j.kim", "reviewed_at": today.isoformat(), "approval_ref": "SEC-1234",
                 "expires_at": (today - datetime.timedelta(days=1)).isoformat()}
        r, code, lines = self.run_("expired", fx, ALLOW=self.allow("expired", [entry]))
        e = r["allowlist"]["entries"][0]
        self.assertEqual((e["status"], e["expired"], e["approval_ref"], r["allowlist"]["expired"]), ("allowed", True, "SEC-1234", 1))
        self.assertEqual((r["verdict"], st(r)["r-allow"]), ("pass", "review"))
        self.assertIn("1 allowlist entry expired", next(x for x in lines if x.startswith("VERDICT=")))
        r, code, _ = self.run_("expired-strict", fx, ALLOW=self.allow("expired", [entry]), REQUIRE_REVIEW="1")
        self.assertEqual((r["verdict"], st(r)["r-allow"]), ("fail", "fail"))
        later = dict(entry, expires_at=(today + datetime.timedelta(days=10)).isoformat())
        r, _, _ = self.run_("soon", fx, ALLOW=self.allow("soon", [later]), REQUIRE_REVIEW="1")
        self.assertEqual(st(r)["r-allow"], "pass")
        self.assertTrue(any("일 뒤(" in w and "만료" in w for w in r["allowlist"]["warnings"]), r["allowlist"]["warnings"])

    def test_unknown_fields_and_kinds_warn(self):
        fx = self.tree("unknown", {self.LEGACY_LINE: self.OLD})
        entry = {"where": self.LEGACY_LINE + ":5", "why": "reads old records", "kind": "temporary", "expires": "2020-01-01",
                 "ticket": "SEC-1"}
        r, _, _ = self.run_("unknown", fx, ALLOW=self.allow("unknown", [entry], {"owner": "x"}))
        w = "\n".join(r["allowlist"]["warnings"])
        self.assertIn("모르는 칸 expires, ticket 은 읽지 않는다", w)
        self.assertIn("목록 맨 위의 모르는 칸 owner", w)
        self.assertIn("kind 'temporary' 은 정해 둔 낱말이 아니다", w)
        self.assertEqual(r["allowlist"]["entries"][0]["status"], "allowed")

    def test_review_max_age(self):
        fx = self.tree("age", {self.LEGACY_LINE: self.OLD})
        entry = {"where": self.LEGACY_LINE + ":5", "why": "reads old records", "kind": "fallback", "reviewed_by": "j.kim",
                 "reviewed_at": "2020-01-02"}
        r, _, _ = self.run_("age-off", fx, ALLOW=self.allow("age", [entry]), REQUIRE_REVIEW="1")
        self.assertEqual(st(r)["r-allow"], "pass")
        r, _, _ = self.run_("age-on", fx, ALLOW=self.allow("age", [entry]), REQUIRE_REVIEW="1", REVIEW_MAX_AGE_DAYS="365")
        self.assertEqual((st(r)["r-allow"], r["params"]["review_max_age_days"]), ("fail", 365))
        self.assertTrue(any("REVIEW_MAX_AGE_DAYS=365" in w for w in r["allowlist"]["warnings"]))


class SmallInputs(unittest.TestCase):
    def test_report_cells_escape_html(self):
        self.assertEqual(prove.md_cell("/x/<img src=x onerror=alert(1)>"), "/x/&lt;img src=x onerror=alert(1)&gt;")
        self.assertEqual(prove.md_cell("a|b & c"), "a\\|b &amp; c")
        self.assertEqual(prove.md_cell("a<b", html=False), "a<b")

    def test_number_settings_take_ascii_digits_only(self):
        for v in ("\u00b2", "\u0663", "1e3", "-1", "+5"):
            with self.subTest(v=v), self.assertRaises(prove.UsageError):
                prove.number({"N": v}, "N", 1, 0, 100)
        self.assertEqual(prove.number({"N": " 30 "}, "N", 1, 0, 100), 30)


class Digest(unittest.TestCase):
    def test_optional_fields_enter_the_digest_only_when_present(self):
        old = {"where": "A.java:1-5", "why": "w", "kind": "fallback"}
        self.assertEqual(al.review_digest([old]), al.review_digest([dict(old, approval_ref=" ", expires_at="")]))
        self.assertNotEqual(al.review_digest([old]), al.review_digest([dict(old, expires_at="2027-01-01")]))
        self.assertNotEqual(al.review_digest([old]), al.review_digest([dict(old, approval_ref="SEC-1")]))

    def test_known_kinds(self):
        self.assertIn("false-positive", al.KINDS)
        self.assertIn("vendored", al.KINDS)

    def test_stale(self):
        self.assertTrue(al.stale("2026-01-01T10:00", "2026-11-19", 30))
        self.assertFalse(al.stale("2026-11-01", "2026-11-19", 30))
        self.assertFalse(al.stale("2020-01-01", "2026-11-19", None))


if __name__ == "__main__":
    unittest.main()
