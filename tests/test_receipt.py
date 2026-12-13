# 일부 from g1mn/pq-proof 7b7803f (MIT): test_numbers_are_written_as_ecmascript_writes_them·test_validate_names_each_problem의
# 시험 벡터는 pq-proof tests/test_receipt.py에서 가져왔다(모듈 이름만 R로). 나머지는 오프라인판에서 새로 썼다.
"""검증 증적: RFC 8785 정규화(PQ-Proof 시험 벡터), 스키마 검사, 그리고 실제 검증 증적의 변조 탐지."""
import copy
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
import version_policy as VP  # noqa: E402
from pqlite import receipt as R  # noqa: E402
from pqlite import tlsprobe as T  # noqa: E402
from pqlite import version as V  # noqa: E402


class Canonical(unittest.TestCase):
    """from g1mn/pq-proof 7b7803f (MIT) tests/test_receipt.py Canonical: 다른 언어 검증기와 같은 receipt_id가 나와야 한다."""

    def test_numbers_are_written_as_ecmascript_writes_them(self):
        for x, want in ((0.0, "0"), (-0.0, "0"), (5e-06, "0.000005"), (1e-07, "1e-7"), (0.015523, "0.015523"),
                        (1e21, "1e+21"), (1e20, "100000000000000000000"), (123.0, "123"), (0.1, "0.1"),
                        (1.5e300, "1.5e+300"), (-2.5, "-2.5"), (7, "7"), (1.2345678901234567e-05, "0.000012345678901234568"),
                        (True, "true"), (None, "null")):
            with self.subTest(x=x):
                self.assertEqual(R.canonical(x), want.encode())
        self.assertEqual(R.canonical({"b": [1.0, "é\n"], "a": {}}), '{"a":{},"b":[1,"é\\n"]}'.encode())

    def test_korean_values_stay_utf8(self):
        self.assertEqual(R.canonical({"k": "통과"}), '{"k":"통과"}'.encode("utf-8"))


class Schema(unittest.TestCase):
    def test_validate_names_each_problem(self):
        schema = R.strict(a=R.SHA, b={"type": "array", "minItems": 1, "items": R.INT})
        self.assertEqual(R.validate({"a": "0" * 64, "b": [1]}, schema), [])
        self.assertEqual(len(R.validate({"a": "xyz", "b": [True], "c": 1}, schema)), 3)
        self.assertEqual(R.validate({"b": []}, schema), ["receipt: missing a", "receipt.b: needs at least 1 items"])

    def test_artifact_paths_stay_inside(self):
        art = R.Artifacts(tempfile.gettempdir())
        for bad in ("artifacts/../x", "/etc/passwd", "other/x", "artifacts/a b"):
            with self.assertRaises(ValueError):
                art._check(bad)


def small_tree(root, files):
    for path, text in files.items():
        p = pathlib.Path(root, path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def zip_tree(src, dest, top):
    with zipfile.ZipFile(dest, "w") as z:
        for p in sorted(pathlib.Path(src).rglob("*")):
            if p.is_file():
                z.write(p, f"{top}/{p.relative_to(src).as_posix()}")
    return dest


class Tamper(unittest.TestCase):
    """examples/classic(폴더) → examples/pqc(zip) + EXTRA_EV 로 검증 증적 하나를 만들고, 한 곳씩 바꿔 verify 가 잡는지 본다.
    TLS 가 없는 예제라 tls_probe 없이 돈다(설치본 pqproof --unit 에서도 증적 무결성 시험이 빠지지 않게, X64)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = cls.tmp.name
        z = zip_tree(PROOF / "examples" / "pqc", os.path.join(t, "fixed.zip"), "pqc")
        extra = os.path.join(t, "extra-test-log.txt")
        pathlib.Path(extra).write_text("app tests: ok\n")
        cls.out = os.path.join(t, "out")
        env = {"EXPECT": "kem,sig", "ALLOW": "none", "RECON": "none", "EXTRA_EV": extra}
        cls.r, cls.code, _ = prove.run(str(PROOF / "examples" / "classic"), z, prove.Params(env), cls.out, quiet=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_run_passes_and_records_everything(self):
        self.assertEqual((self.r["verdict"], self.code), ("pass", 0), self.r["checks"])
        self.assertEqual(self.fails(self.out), [])
        self.assertEqual(self.r["inputs"]["fixed"]["kind"], "zip")
        self.assertEqual(self.r["inputs"]["fixed"]["root"], "in/fixed/pqc")
        self.assertEqual(len(self.r["extra"]), 1)
        probe = [t for t in self.r["tools"] if t["name"] == "tls_probe"]
        self.assertEqual(bool(probe), os.access(str(T.host_binary()), os.X_OK))  # 없는 바이너리는 적지 않는다(X68)
        self.assertTrue(all(t["sha256"] for t in probe))
        self.assertTrue(any(t["name"] == "tls_probe source" and t["sha256"] for t in self.r["tools"]))

    def test_absent_probe_is_not_recorded(self):
        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.object(T, "host_binary", return_value=pathlib.Path(empty, "tls_probe-x-y")):
            self.assertIsNone(prove.probe_tool())
        with mock.patch.object(T, "host_binary", side_effect=RuntimeError("no build for this platform")):
            self.assertIsNone(prove.probe_tool())

    def copy(self, name):
        d = os.path.join(self.tmp.name, name)
        shutil.copytree(self.out, d, symlinks=True)
        return d

    def fails(self, d):
        return [w for ok, w in R.verify(d) if not ok]

    def test_changed_verdict_breaks_the_id(self):
        d = self.copy("verdict")
        p = os.path.join(d, "receipt.json")
        r = json.loads(pathlib.Path(p).read_text())
        r["verdict"] = "fail"
        pathlib.Path(p).write_text(json.dumps(r))
        bad = self.fails(d)
        self.assertTrue(any("receipt_id" in w for w in bad))
        self.assertTrue(any("checks give" in w for w in bad))

    def test_residue_hash_in_tools_must_match_the_copy(self):
        d = self.copy("residue-tool")
        p = os.path.join(d, "receipt.json")
        r = json.loads(pathlib.Path(p).read_text())
        res = next(t for t in r["tools"] if t["name"] == "residue")
        self.assertEqual(res["sha256"], r["java"]["script_sha256"])
        res["sha256"] = "0" * 64
        r["receipt_id"] = R.compute_id(r)  # id 를 다시 맞춰도 칸끼리 어긋난 것은 잡는다
        pathlib.Path(p).write_text(json.dumps(r))
        self.assertTrue(any("tools[] lists the residue script" in w for w in self.fails(d)))

    def test_changed_artifact_unlisted_file_tree_and_page(self):
        d = self.copy("files")
        with open(os.path.join(d, "artifacts", "weakening.json"), "a") as f:
            f.write(" ")
        pathlib.Path(d, "artifacts", "note.txt").write_text("added later\n")
        with open(os.path.join(d, "in", "fixed", "pqc", "README.md"), "a") as f:
            f.write("changed later\n")
        with open(os.path.join(d, "receipt.html"), "a") as f:
            f.write("<!-- -->")
        with open(os.path.join(d, "README.txt"), "a") as f:
            f.write("changed later\n")
        bad = "\n".join(self.fails(d))
        self.assertIn("artifacts/weakening.json", bad)
        self.assertIn("artifacts/note.txt: in the receipt directory but not in the receipt", bad)
        self.assertIn("inputs.fixed: tree hashes to", bad)
        self.assertIn("receipt.html differs", bad)
        self.assertIn("README.txt differs from this receipt", bad)

    def edited(self, name, change):
        d = self.copy(name)
        p = os.path.join(d, "receipt.json")
        r = json.loads(pathlib.Path(p).read_text())
        change(r)
        r["receipt_id"] = R.compute_id(r)
        pathlib.Path(p).write_text(json.dumps(r))
        return "\n".join(self.fails(d))

    def test_a_hash_reference_must_name_its_artifact(self):
        bad = self.edited("ref", lambda r: r["changed"].update(file_sha256="0" * 64))
        self.assertIn(f"receipt.changed.file: artifacts/changed-files.json with sha256 {'0' * 64} is not an artifact", bad)

    def test_deck_json_needs_deck_meta(self):
        self.assertIn("deck.json is there, but the receipt has no deck_meta", self.edited("deck", lambda r: r.pop("deck_meta")))

    def test_summary_checks_must_follow_the_numbers(self):
        def status(r, cid, s):
            next(c for c in r["checks"] if c["id"] == cid)["status"] = s

        def tls(r):
            status(r, "b-tls", "pass")
            r["tls"].update(applicable=True, targets=[{"ok": False}])
        cases = [
            (lambda r: r["java"]["fixed"]["families"]["G-RSA"].update(code=1), "c-classic is pass, but residue counts 1 classical lines"),
            (lambda r: r["weakening"]["deny"].append({}), "b-weakening is pass, but weakening.deny has 1 items"),
            (lambda r: r["cbom"]["fixed"].update(blocking=1), "a-cbom is pass, but cbom.fixed.blocking is 1"),
            (tls, "b-tls is pass, but a target failed"),
        ]
        cases.append((lambda r: status(r, "c-expect", "undecided"), "verdict is 'pass', but the checks give 'undecided'"))
        self.assertEqual(R.consistency(self.r), [])
        for change, want in cases:
            with self.subTest(want=want):
                r = copy.deepcopy(self.r)
                change(r)
                self.assertIn(want, "\n".join(R.consistency(r)))

    @unittest.skipUnless(hasattr(os, "mkfifo") and R.NOFOLLOW_FD, "the lstat fallback opens without O_NONBLOCK, so a FIFO would block")
    def test_an_artifact_that_is_not_a_regular_file_is_refused(self):
        d = self.copy("fifo")
        p = os.path.join(d, "artifacts", "weakening.json")
        os.remove(p)
        os.mkfifo(p)
        self.assertIn("artifacts/weakening.json is not a regular file", "\n".join(self.fails(d)))

    @unittest.skipUnless(R.NOFOLLOW_FD, "the lstat fallback is tested in test_evidence_strict")
    def test_an_artifact_that_is_a_link_is_refused(self):
        d = self.copy("link")
        p = os.path.join(d, "artifacts", "weakening.json")
        outside = os.path.join(self.tmp.name, "weakening-outside.json")
        shutil.copy2(p, outside)
        os.remove(p)
        os.symlink(outside, p)
        self.assertIn("artifacts/weakening.json: cannot be read", "\n".join(self.fails(d)))

    def test_paths_with_dot_parts_are_refused(self):
        for rel in ("../receipt.json", "artifacts/../receipt.json", "./receipt.json", "artifacts//weakening.json"):
            with self.subTest(rel=rel), self.assertRaisesRegex(ValueError, "not a plain path"):
                R._read_nofollow(self.out, rel)

    def test_page_is_self_contained(self):
        page = pathlib.Path(self.out, "receipt.html").read_text()
        self.assertNotRegex(page, r"(?i)<(?:script|link|img)[^>]+(?:src|href)=\"?https?:")
        self.assertIn('data-theme="dark"', page)
        self.assertIn("word-break:keep-all", page)
        frag = pathlib.Path(self.out, "tables", "fragment.html").read_text()
        self.assertTrue(frag.startswith('<section class="pqcproof">'))
        self.assertNotIn("<script", frag)


class CaP256(unittest.TestCase):
    """ECDSA P-256 CA 키 검토 표시(Chrome 이 2027-03-15부터 그런 CA 키를 믿지 않을 계획): 잎을 뺀 자리만 보고, 판정은 건드리지 않는다.
    값의 꼴은 tls_probe 0.8.0 출력 그대로(tests/test_tlsprobe.py 의 chain_key·verified_key, 쉼표로 잇고 잎이 먼저)."""

    GOLDEN = PROOF / "tests" / "golden" / "evidence" / "f4-v0.12.0-tls" / "receipt.json"

    def target(self, chain_key, verified_key, trust="system"):
        h = {"ok": True, "group": "X25519MLKEM768", "chain_sig": "ECDSA-SHA256", "chain_key": chain_key, "verified_key": verified_key}
        return {"target": "127.0.0.1:443@localhost", "trust": trust, "ok": True, "why": [], "hybrid": h,
                "classical": dict(h, group="X25519"), "both": dict(h)}

    def test_every_trust_mode_gets_the_conditional_note(self):
        # 루트가 Chrome Root Store 에 있는지는 신뢰 방식으로 가릴 수 없다(CA 파일로 공개 루트를 고정하기도 한다). 그래서 모두 표시하고,
        # 글이 조건(Root Store 로 이어지면)과 사설 PKI 제외를 말한다(2026-12-11 고친 원문)
        want = R.ca_p256(self.target("ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256"))
        for trust in ("ca-file", "tofu", None):
            with self.subTest(trust):
                self.assertEqual(R.ca_p256(self.target("ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256", trust)), want)
        ko, en = R.ca_p256_note(want), R.ca_p256_note(want, en=True)
        self.assertIn("이 사슬이 Chrome Root Store 의 루트로 이어지면", ko)
        self.assertIn("로컬에서 신뢰한 사설 PKI 는 해당하지 않는다", ko)
        self.assertIn("If this chain leads to a root in the Chrome Root Store", en)
        self.assertIn("locally trusted private PKIs are not affected", en)
        r = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256", trust="ca-file")
        self.assertIn(R.CA_P256_URL, R.render_html(r))
        self.assertIn(R.CA_P256_URL, prove.report_md(r, [], None))

    @staticmethod
    def at(where):
        return sorted({(f, i) for _, f, i in where})

    def test_which_positions_count(self):
        cases = [
            (("ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256,ECDSA-P-256"),
             [("chain_key", 2), ("verified_key", 2), ("verified_key", 3)]),      # 중간과 앵커가 P-256
            (("ML-DSA-65", "ML-DSA-65,ECDSA-P-256"), [("verified_key", 2)]),       # 서버가 보내지 않은 루트도 CA 자리다
            (("ECDSA-P-256,ECDSA-P-384", "ECDSA-P-256,ECDSA-P-384,ECDSA-P-384"), []),  # P-384 CA
            (("ECDSA-P-256,RSA-2048", "ECDSA-P-256,RSA-2048,RSA-4096"), []),           # RSA CA
            (("ECDSA-P-256", "ECDSA-P-256,ML-DSA-65"), []),                           # 잎만 P-256
            (("ECDSA-P-256", "ECDSA-P-256"), []),                                     # 자기 서명 잎을 앵커로(TOFU)
            ((None, None), []),                                                       # 0.8.0 전 탐침·실패한 접속
        ]
        for (ck, vk), want in cases:
            with self.subTest(chain_key=ck, verified_key=vk):
                self.assertEqual(self.at(R.ca_p256(self.target(ck, vk))), want)
        only_both = {"target": "x", "trust": "system", "hybrid": {"ok": False}, "classical": {"ok": False},
                     "both": {"chain_key": "ECDSA-P-384,ECDSA-P-256", "verified_key": None}}
        self.assertEqual(R.ca_p256(only_both), [("both", "chain_key", 2)], "every handshake is read")

    def test_note_names_the_plan_the_source_and_the_handshakes(self):
        where = R.ca_p256(self.target("ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256"))
        ko, en = R.ca_p256_note(where), R.ca_p256_note(where, en=True)
        for text in (ko, en):
            self.assertIn("2027-03-15", text)
            self.assertIn(R.CA_P256_URL, text)
            self.assertIn("Chrome Root Store", text)
        # 같은 자리를 본 접속은 한 번에 적는다. CA 자리는 위치로만 정하므로 '잎 다음 인증서' 라고 쓴다
        self.assertIn("잎 다음 인증서(CA 자리로 보이는 곳)의 키가 ECDSA P-256(보낸 사슬 2번째, 검증 사슬 2번째"
                      "(하이브리드 전용 제시·옛 클라이언트·함께 제시))", ko)
        self.assertIn("after the leaf, where a CA would sit (sent chain certificate 2, verified chain certificate 2 "
                      "(hybrid-only offer, old client, combined offer))", en)
        split = [("classical", "verified_key", 3), ("both", "chain_key", 2)]
        self.assertIn("검증 사슬 3번째(옛 클라이언트); 보낸 사슬 2번째(함께 제시)", R.ca_p256_note(split))
        self.assertEqual(R.ca_p256_note([]), "")

    def test_since_versions_are_not_after_this_version(self):
        # 출시 판 기준을 실제 판보다 낮게(예: 0.13.1) 잡으면 0.13.x 증적의 receipt.html·README.txt 를 --verify 가 다시 그릴 때
        # 바이트가 달라진다. 반대로 지금 판보다 높으면 이 판이 쓴 증적에 새 글이 빠진다
        # 하한은 CHANGELOG 의 마지막 날짜 붙은 릴리스(지금 판보다 앞선 것). 다음 판 개발을 시작해 이 목록의 판이 출시 판이 되면 목록에서 뺀다
        rel = re.match(r"([0-9]+)\.([0-9]+)\.([0-9]+)", V.tool_version())
        now = tuple(int(x) for x in rel.groups())
        last = VP.last_release(V.tool_version(), (PROOF / "CHANGELOG.md").read_text(encoding="utf-8"))
        self.assertIsNotNone(last, "CHANGELOG.md has no dated release before this version")
        floor = VP.semver(last)
        for name in ("CA_P256_SINCE", "CDX_17_SINCE", "DEV_MAIN_LINK_SINCE"):
            with self.subTest(name):
                since = getattr(R, name)
                self.assertLessEqual(since, now, f"{name} {since} is after __version__ {V.tool_version()}: "
                                                 "evidence this version writes would miss the new text")
                self.assertGreater(since, floor, f"{name} {since} must be after {last}: --verify redraws {last} evidence byte for byte "
                                                 f"(if {name} shipped in an earlier release, drop it from this list)")

    def test_readme_links_follow_the_tag(self):
        # 개발 판은 태그가 없어 main, 릴리스 판과 0.14.0 전 판(개발 판 꼴 포함)은 예전처럼 태그를 가리킨다
        r = json.loads(self.GOLDEN.read_text(encoding="utf-8"))
        old = R.render_readme(r)
        self.assertIn("/blob/v0.12.0/", old)
        for ver, ref in (("0.14.0.dev0", "main"), ("0.14.0.dev3", "main"), ("0.14.0", "v0.14.0"), ("0.13.0.dev1", "v0.13.0")):
            with self.subTest(ver):
                text = R.render_readme(dict(r, tool_version=ver))
                self.assertIn(f"/pqproof/blob/{ref}/guide/outputs.md", text)
                self.assertNotIn("/blob/v0.14.0/" if ref == "main" else "/blob/main/", text)
        self.assertEqual(R.render_readme(dict(r, tool_version="0.13.0")), old.replace("0.12.0", "0.13.0"))

    def golden(self, tool_version, chain_key, verified_key, refused=False, trust="system"):
        r = json.loads(self.GOLDEN.read_text(encoding="utf-8"))
        r["tool_version"] = tool_version
        t = r["tls"]["targets"][0]
        t["trust"] = trust
        for k in ("hybrid", "classical"):
            t[k].update(chain_sig="ECDSA-SHA256", chain_key=chain_key, verified_key=verified_key)
        t["both"] = dict(t["hybrid"])
        if refused:  # 하이브리드 전용·함께 제시가 거부되어 사슬이 없고, 옛 클라이언트에만 사슬이 있다
            for k in ("hybrid", "both"):
                t[k] = {"ok": False, "error": "handshake failure", "protocol": None, "group": None}
        return r

    def test_html_marks_it_from_0_14_0_and_keeps_the_verdict(self):
        r = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256")
        before = (r["verdict"], [c["status"] for c in r["checks"]], R.derive_verdict(r["checks"]))
        page = R.render_html(r)
        self.assertIn(R.CA_P256_URL, page)
        self.assertIn('<span class="muted">참고: 잎 다음 인증서(CA 자리로 보이는 곳)의 키가 ECDSA P-256(보낸 사슬 2번째, 검증 사슬 2번째', page)
        self.assertNotIn('<span class="s-review nowrap">검토 필요</span> 잎 다음', page)  # 검사 상태 배지가 아니다
        self.assertEqual((r["verdict"], [c["status"] for c in r["checks"]], R.derive_verdict(r["checks"])), before)
        self.assertTrue(r["tls"]["targets"][0]["ok"])
        self.assertIn(R.CA_P256_URL, R.render_html(self.golden("0.14.0.dev0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256")))
        # 옛 판의 receipt.html 은 --verify 가 바이트까지 다시 맞춘다: 0.13.0 증적에는 그리지 않는다
        self.assertNotIn(R.CA_P256_URL, R.render_html(self.golden("0.13.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256")))
        self.assertNotIn(R.CA_P256_URL, R.render_html(self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-384", "ECDSA-P-256,ECDSA-P-384")))

    def test_chain_cell_falls_back_to_the_handshake_with_a_chain(self):
        r = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256", refused=True)
        self.assertEqual(R.chain_source(r["tls"]["targets"][0])[0], "classical")
        page = R.render_html(r)
        self.assertIn('<span class="muted">옛 클라이언트 접속</span><br>서명 ECDSA-SHA256<br>공개키 ECDSA-P-256,ECDSA-P-256', page)
        self.assertIn("검증 사슬 2번째(옛 클라이언트))", page)
        md = prove.report_md(r, [], None)
        self.assertIn("옛 클라이언트 접속의 사슬 서명 `ECDSA-SHA256`", md)
        self.assertIn("참고: 잎 다음 인증서", md)
        # 함께 제시에 사슬이 있으면 그것을 먼저 그린다
        both = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256", refused=True)
        both["tls"]["targets"][0]["both"] = dict(both["tls"]["targets"][0]["classical"])
        self.assertEqual(R.chain_source(both["tls"]["targets"][0])[0], "both")
        # 보낸 사슬(chain_key)만 있는 접속도 고르므로 report.md 는 그 칸을 적는다(없는 칸은 적지 않는다)
        bare = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "", refused=True)
        cl = bare["tls"]["targets"][0]["classical"]
        del cl["chain_sig"], cl["verified_key"]
        self.assertEqual(R.chain_source(bare["tls"]["targets"][0])[0], "classical")
        md = prove.report_md(bare, [], None)
        self.assertIn("; 옛 클라이언트 접속의 보낸 사슬 공개키 `ECDSA-P-256,ECDSA-P-256`;", md)
        self.assertNotIn("검증 사슬 공개키 ``", md)
        self.assertNotIn("사슬 서명 `", md)
        # 0.13.0 증적은 예전처럼 하이브리드 칸만 그린다(빈 칸 '-' 그대로, 표시 없음)
        old = R.render_html(self.golden("0.13.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256", refused=True))
        self.assertIn("서명 -<br>공개키 -", old)
        self.assertNotIn("<span class=\"muted\">옛 클라이언트 접속</span>", old)
        self.assertNotIn(R.CA_P256_URL, old)

    def test_report_md_marks_it(self):
        r = self.golden("0.14.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256")
        md = prove.report_md(r, [], None)
        self.assertIn("; 참고: 잎 다음 인증서(CA 자리로 보이는 곳)의 키가 ECDSA P-256(보낸 사슬 2번째, 검증 사슬 2번째", md)
        self.assertNotIn("검토:", md)
        self.assertNotIn(R.CA_P256_URL, prove.report_md(self.golden("0.14.0", "ECDSA-P-256", "ECDSA-P-256,RSA-4096"), [], None))
        # 판 기준은 receipt.html 과 같은 한 곳(ca_p256_applies)
        self.assertNotIn(R.CA_P256_URL, prove.report_md(self.golden("0.13.0", "ECDSA-P-256,ECDSA-P-256", "ECDSA-P-256,ECDSA-P-256"), [], None))


@unittest.skipUnless(os.access(str(T.host_binary()), os.X_OK), "tls_probe 바이너리 없음(bash build-probe.sh 또는 pqproof build-probe)")
class TamperTls(unittest.TestCase):
    """zip 입력 + TLS 대상·기준선으로 증적을 만들어 TLS 칸이 다 적히고 verify 가 통과하는지 본다(tls_probe 가 있을 때만)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = cls.tmp.name
        orig = small_tree(os.path.join(t, "o"), {"app/README.md": "x\n", "app/run.sh": "echo hi\n"})
        z = os.path.join(t, "fixed.zip")
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("app/README.md", "x\n")
            f.writestr("app/run.sh", "echo hi\n")
            f.writestr("app/server.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n")
        cls.runner = T.HostRunner(os.path.join(t, "srv"))
        os.makedirs(cls.runner.tls_dir)
        cls.runner.run(["cert", "-hosts=localhost,127.0.0.1", cls.runner.tls_dir])
        a, b = cls.runner.ref_addr(), cls.runner.ref_addr()
        cls.runner.start(T.serve_args(a, T.REFERENCE_POSITIVE, cls.runner.path("cert.pem"), cls.runner.path("key.pem")))
        cls.runner.start(T.serve_args(b, "X25519", cls.runner.path("cert.pem"), cls.runner.path("key.pem")))
        env = {"EXPECT": "tls", "TLS_TARGETS": f"{a}@localhost#{cls.runner.path('ca.pem')}", "TLS_TARGETS_ORIG": b}
        cls.out = os.path.join(t, "out")
        cls.r, cls.code, cls.lines = prove.run(os.path.join(orig, "app"), z, prove.Params(env), cls.out, quiet=True)

    @classmethod
    def tearDownClass(cls):
        cls.runner.stop()
        cls.tmp.cleanup()

    def test_p256_ca_note_reaches_the_screen_the_report_and_the_page(self):
        # 시험 CA 는 ECDSA P-256(tls_probe cert 기본 -alg ecdsa)이고 CA 파일로 믿는다. 참고 글은 판정과 무관하게 세 곳에 같은 글로 나온다
        t0 = self.r["tls"]["targets"][0]
        where = R.ca_p256(t0)
        self.assertTrue(where, t0)
        note = R.ca_p256_note(where)
        self.assertIn(f"  {R.NOTE_WORD[0]}  {t0['addr']}@{t0['servername']}: {note}", "\n".join(self.lines))
        with open(os.path.join(self.out, "tables", "report.md"), encoding="utf-8") as f:
            self.assertIn(note, f.read())
        with open(os.path.join(self.out, "receipt.html"), encoding="utf-8") as f:
            self.assertIn(R._e(note), f.read())

    def test_tls_run_passes_and_records_everything(self):
        self.assertEqual((self.r["verdict"], self.code), ("pass", 0), self.r["checks"])
        self.assertEqual([w for ok, w in R.verify(self.out) if not ok], [])
        self.assertEqual(self.r["inputs"]["fixed"]["root"], "in/fixed/app")
        self.assertEqual(self.r["tls"]["baseline"][0]["hybrid"]["kind"], "failed")  # 기준선(X25519 전용)은 기록만
        # 교차 확인 칸은 늘 있다. OpenSSL 3.5 이상이면 맞았는지(True), 아니면(우분투 러너의 3.0, 맥 LibreSSL) null 과 '교차 확인 불가'
        t0 = self.r["tls"]["targets"][0]
        self.assertIn("openssl_agrees", t0)
        if prove.openssl_35(prove.Params({}).openssl):
            self.assertTrue(t0["openssl_agrees"])
        else:
            self.assertIsNone(t0["openssl_agrees"])
            self.assertIn("교차 확인 불가", t0.get("openssl_note", ""))
        self.assertTrue(any("server.py" in s for s in self.r["tls"]["signals"]))
        self.assertTrue(any(t["name"] == "tls_probe" and t["sha256"] for t in self.r["tools"]))


if __name__ == "__main__":
    unittest.main()
