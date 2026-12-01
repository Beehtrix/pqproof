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
from contextlib import redirect_stdout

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

    def test_main_skips_a_folder_without_receipt(self):
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty, exist_ok=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = rj.main([empty, "--profile", "cnsa2"])
        self.assertEqual(code, 1)
        self.assertIn("건너뜀", buf.getvalue())
        self.assertIn("receipt.json", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
