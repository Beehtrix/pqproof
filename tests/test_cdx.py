"""CycloneDX 1.7 CBOM 내보내기(0.7.0, pqlite/cdx.py): 이름·primitive·보안 범주 대응, 결정성, 가림, 실행 산출물, 공식 스키마 검증."""
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

PROOF = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROOF))
import prove  # noqa: E402
from pqlite import cdx  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import version as ver  # noqa: E402

SCHEMA_FILES = ("bom-1.7.schema.json", "cryptography-defs.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


def it(alg, use="", threat="", status="info", loc="src/a.py:1", tool="cbom-scan", reason="", note=""):
    return {"alg": alg, "use": use, "threat": threat, "status": status, "loc": loc, "tool": tool, "reason": reason, "note": note, "source": tool}


META = {"mode": "pair", "tree": "fixed", "tree_sha256": "0" * 64, "tool_version": "0.0.0", "ruleset_version": "7",
        "ruleset_sha256": "1" * 64, "scope": "all"}


def comp(doc, name, asset=None):
    """이름이 같은 컴포넌트 하나. 같은 이름이 알고리즘과 키처럼 assetType 이 다르면 asset 으로 고른다."""
    got = [c for c in doc["components"] if c["name"] == name
           and (asset is None or c.get("cryptoProperties", {}).get("assetType") == asset)]
    assert len(got) == 1, (name, [c["name"] for c in doc["components"]])
    return got[0]


def alg_props(c):
    return c["cryptoProperties"]["algorithmProperties"]


ALL_KINDS = [
    it("ML-KEM-768", "키교환", "안전(PQC)"), it("ML-KEM-512", "키교환", "보안레벨 3 미만(PQC)", "block", "src/w.py:3"),
    it("ML-DSA-44", "signature", "weak-pqc", "block", "W.java:9", "scan.py"), it("ML-DSA-65", "서명", "안전(PQC)", loc="S.java:4"),
    it("SLH-DSA-SHA2-192s", "서명", "안전(PQC)"), it("X25519MLKEM768", "키교환", "안전(PQC 하이브리드)"),
    it("x25519mlkem768", "키교환", "안전(PQC 하이브리드)", loc="nginx.conf:12"), it("SMAUG-T3", "키교환", "안전(PQC)"),
    it("NTRU+KEM768", "키교환", "안전(PQC)"), it("HAETAE3", "서명", "안전(PQC)"), it("AIMer128f", "서명", "안전(PQC)"),
    it("RSA-3072", "서명", "쇼어로 깨짐", "block"), it("RSA", "서명·암호화", "쇼어로 깨짐", "allow", reason="허용 목록 #1"),
    it("EC secp256r1", "키교환", "쇼어로 깨짐", loc="a.go:1"), it("EC SECP256R1", "키교환", "쇼어로 깨짐", loc="a.go:2"),
    it("EC-256 prime256v1", "개인키(파일)", "쇼어로 깨짐", loc="keys/k.pem"), it("", "미확인", "미확인"),
    it("ML-KEM,ML-DSA", "", "안전(PQC)"), it("cryptography 48", "라이브러리", "간접(라이브러리)", loc="requirements.txt:2"),
    it("RSA-2048 / 서명 sha256WithRSAEncryption", "인증서", "쇼어로 깨짐", loc="certs/s.crt"),
    it("TLSv1.2", "프로토콜", "고전 취약(양자 무관)", loc="nginx.conf:3"),
    it("X25519MLKEM768", "키교환(TLS 협상)", "안전(PQC 하이브리드)", loc="host.example:443"),
    it("RSA-2048", "서명", "쇼어로 깨짐", "comment", "gen/test/ks.p12", note="password=hunter2hunter2"),
]


class Mapping(unittest.TestCase):
    def setUp(self):
        self.doc = cdx.build(ALL_KINDS, META)

    def test_fips_levels_and_oids(self):
        c = comp(self.doc, "ML-KEM-768")
        self.assertEqual((alg_props(c)["primitive"], alg_props(c)["parameterSetIdentifier"], alg_props(c)["nistQuantumSecurityLevel"],
                          c["cryptoProperties"]["oid"]), ("kem", "768", 3, "2.16.840.1.101.3.4.4.2"))
        self.assertEqual(alg_props(comp(self.doc, "ML-KEM-512"))["nistQuantumSecurityLevel"], 1)
        self.assertEqual(alg_props(comp(self.doc, "ML-DSA-44"))["nistQuantumSecurityLevel"], 2)  # FIPS 204: category 2, not 1
        self.assertEqual(comp(self.doc, "ML-DSA-65")["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.18")
        self.assertEqual(alg_props(comp(self.doc, "SLH-DSA-SHA2-192s"))["nistQuantumSecurityLevel"], 3)

    def test_the_verdict_is_copied_not_made(self):
        w = comp(self.doc, "ML-KEM-512")
        self.assertIn({"name": "pqproof:threat", "value": "보안레벨 3 미만(PQC)"}, w["properties"])
        self.assertIn({"name": "pqproof:status", "value": "block"}, w["properties"])
        self.assertIn("status=block", w["evidence"]["occurrences"][0]["additionalContext"])

    def test_hybrid_group_is_one_combiner(self):
        c = [x for x in self.doc["components"] if x["name"] == "X25519MLKEM768"]
        self.assertEqual(len(c), 1)
        self.assertEqual(alg_props(c[0]), {"primitive": "combiner"})
        self.assertNotIn("oid", c[0]["cryptoProperties"])
        self.assertEqual(len(c[0]["evidence"]["occurrences"]), 3)

    def test_kpqc_names_stay_as_written(self):
        for name, prim in (("SMAUG-T3", "kem"), ("NTRU+KEM768", "kem"), ("HAETAE3", "signature"), ("AIMer128f", "signature")):
            with self.subTest(name=name):
                p = alg_props(comp(self.doc, name))
                self.assertEqual(p, {"primitive": prim})

    def test_classical(self):
        r = alg_props(comp(self.doc, "RSA-3072"))
        self.assertEqual((r["primitive"], r["parameterSetIdentifier"], r["nistQuantumSecurityLevel"]), ("signature", "3072", 0))
        self.assertEqual(alg_props(comp(self.doc, "RSA"))["primitive"], "unknown")  # 서명·암호화 is ambiguous
        ec = comp(self.doc, "EC-secp256r1", "algorithm")
        self.assertEqual((alg_props(ec)["ellipticCurve"], len(ec["evidence"]["occurrences"])), ("secg/secp256r1", 2))
        self.assertEqual(sum(1 for p in ec["properties"] if p["name"] == "pqproof:alg_raw"), 2)
        for name in ("KCDSA", "EC-KCDSA", "ECKCDSA", "SHA256withKCDSA", "HAS160withKCDSA"):  # 규칙 묶음 9: 용도 칸이 비어도 서명으로 분류
            self.assertEqual(cdx.classify(name, "")[1], {"primitive": "signature"}, name)

    def test_spec_1_7(self):
        """1.7 의 꼴: specVersion·$schema, deprecated 된 algorithmProperties.curve 대신 ellipticCurve(cryptography-defs 식별자)."""
        self.assertEqual((self.doc["specVersion"], self.doc["$schema"]), ("1.7", "http://cyclonedx.org/schema/bom-1.7.schema.json"))
        aps = [c["cryptoProperties"]["algorithmProperties"] for c in self.doc["components"]
               if "algorithmProperties" in c.get("cryptoProperties", {})]
        self.assertFalse([a for a in aps if "curve" in a], "curve is deprecated in 1.7")
        # 1.7.2 cryptography-defs.schema.json ellipticCurvesEnum 에 있는 이름(Schema 시험이 공식 스키마로 다시 본다)
        for bits in ("256", "384", "521"):
            self.assertEqual(cdx.classify(f"secp{bits}r1", "")[1].get("ellipticCurve"), f"secg/secp{bits}r1")
        self.assertEqual(cdx.classify("prime256v1", "")[1].get("ellipticCurve"), "secg/secp256r1")

    def test_readme_names_the_version_the_evidence_was_written_with(self):
        r = json.loads((PROOF / "tests" / "golden" / "evidence" / "f4-v0.12.0-tls" / "receipt.json").read_text(encoding="utf-8"))
        self.assertIn("as CycloneDX 1.6,", rc.render_readme(r))  # --verify redraws an old README.txt byte for byte
        self.assertIn("as CycloneDX 1.7,", rc.render_readme(dict(r, tool_version="0.14.0")))

    def test_unknown_and_lists_stay_raw(self):
        self.assertEqual(alg_props(comp(self.doc, "unknown")), {"primitive": "unknown"})
        self.assertEqual(alg_props(comp(self.doc, "ML-KEM,ML-DSA")), {"primitive": "unknown"})

    def test_asset_types(self):
        self.assertEqual(comp(self.doc, "cryptography 48")["type"], "library")
        self.assertNotIn("cryptoProperties", comp(self.doc, "cryptography 48"))
        self.assertEqual(comp(self.doc, "RSA-2048 / 서명 sha256WithRSAEncryption")["cryptoProperties"]["assetType"], "certificate")
        key = comp(self.doc, "EC-secp256r1", "related-crypto-material")  # same name as the algorithm, separate asset
        self.assertEqual(key["cryptoProperties"]["relatedCryptoMaterialProperties"], {"type": "private-key"})
        self.assertEqual(comp(self.doc, "TLSv1.2")["cryptoProperties"]["assetType"], "protocol")

    def test_locations(self):
        occ = {o["location"]: o for c in self.doc["components"] for o in c["evidence"]["occurrences"]}
        self.assertEqual(occ["src/a.py"]["line"], 1)
        self.assertNotIn("line", occ["gen/test/ks.p12"])
        self.assertNotIn("line", occ["host.example:443"])  # a TLS target is host:port, not file:line

    def test_one_occurrence_per_row(self):
        self.assertEqual(sum(len(c["evidence"]["occurrences"]) for c in self.doc["components"]), len(ALL_KINDS))

    def test_deterministic_and_order_free(self):
        a = json.dumps(cdx.build(ALL_KINDS, META), sort_keys=True, ensure_ascii=False)
        b = json.dumps(cdx.build(list(reversed(ALL_KINDS)), META), sort_keys=True, ensure_ascii=False)
        self.assertEqual(a, b)
        self.assertRegex(self.doc["serialNumber"], r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        self.assertNotIn("timestamp", self.doc["metadata"])

    def test_refs_and_property_names(self):
        refs = [c["bom-ref"] for c in self.doc["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertFalse(any(r.startswith("urn:cdx:") for r in refs))
        names = {p["name"] for c in self.doc["components"] for p in c.get("properties", [])} | {p["name"] for p in self.doc["metadata"]["properties"]}
        self.assertTrue(all(re.fullmatch(r"(cdx|pqproof)(:[a-z0-9_-]+)+", n) for n in names), names)

    def test_prove_masks_the_note(self):
        tmp = tempfile.mkdtemp(prefix="pqproof-cdx-")
        self.addCleanup(shutil.rmtree, tmp, True)
        art = rc.Artifacts(tmp)
        prove.write_cdx(art, "tables/x.cdx.json", ALL_KINDS, META)
        text = pathlib.Path(tmp, "tables", "x.cdx.json").read_text(encoding="utf-8")
        self.assertNotIn("hunter2hunter2", text)
        self.assertIn(prove.MASK, text)


@unittest.skipUnless(shutil.which("bash") and prove.default_openssl(), "bash 또는 openssl 없음")
class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pqproof-cdx-run-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_inventory_writes_the_same_bytes_twice(self):
        outs = []
        for n in ("a", "b"):
            out = os.path.join(self.tmp, "inv-" + n)
            summary, _ = prove.inventory(str(PROOF / "examples" / "pqc"), prove.Params({}), out, quiet=True)
            outs.append(pathlib.Path(out, "tables", "cbom.cdx.json").read_bytes())
            self.assertIn("tables/cbom.cdx.json", [a["path"] for a in summary["artifacts"]])
            doc = json.loads(outs[-1])
            self.assertEqual(sum(len(c["evidence"]["occurrences"]) for c in doc["components"]), summary["cbom"]["rows"])
        self.assertEqual(outs[0], outs[1])

    def test_pair_lists_both_files_and_verifies(self):
        out = os.path.join(self.tmp, "pair")
        r, _, _ = prove.run(str(PROOF / "examples" / "classic"), str(PROOF / "examples" / "pqc"), prove.Params({"RECON": "none"}), out, {}, quiet=True)
        paths = [a["path"] for a in r["artifacts"]]
        self.assertIn("tables/cbom-orig.cdx.json", paths)
        self.assertIn("tables/cbom-fixed.cdx.json", paths)
        self.assertEqual([w for ok, w in rc.verify(out) if not ok], [])
        self.assertEqual(r["ruleset_version"], ver.ruleset_history()[0])  # no rule file changed for the export


def _schema_dir():
    d = os.environ.get("CDX_SCHEMA_DIR")
    return d if d and all(os.path.isfile(os.path.join(d, f)) for f in SCHEMA_FILES) else None


class MiniDraft7:
    """jsonschema 가 없는 기계에서 쓰는 draft-07 일부(표준 라이브러리만): CycloneDX 1.7 스키마가 쓰는 낱말 가운데 $ref(같은 파일·다른 파일),
    type, enum, const, required, properties, additionalProperties, items, minItems, uniqueItems, minimum, maximum, minLength,
    maxLength, pattern, allOf, anyOf, oneOf, not, if/then/else 를 본다. format 은 보지 않는다. CI 는 jsonschema 로 전부 본다."""

    TYPES = {"object": dict, "array": list, "string": str, "boolean": bool}

    def __init__(self, schemas):
        self.files = {s["$id"].rsplit("/", 1)[-1]: s for s in schemas}
        self.root = schemas[0]["$id"].rsplit("/", 1)[-1]

    def resolve(self, ref, base):
        name, _, pointer = ref.partition("#")
        name = name or base
        node = self.files[name]
        for part in [x for x in pointer.split("/") if x]:
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node, name

    def typed(self, x, t):
        if t == "integer":
            return isinstance(x, int) and not isinstance(x, bool)
        if t == "number":
            return isinstance(x, (int, float)) and not isinstance(x, bool)
        if t == "null":
            return x is None
        return isinstance(x, self.TYPES[t]) and (t == "boolean" or not isinstance(x, bool))

    def errors(self, x, sch=None, base=None, path=""):
        sch, base = (self.files[self.root], self.root) if sch is None else (sch, base)
        if sch is True or sch == {}:
            return []
        if sch is False:
            return [f"{path}: not allowed"]
        out = []
        if "$ref" in sch:
            target, where = self.resolve(sch["$ref"], base)
            out += self.errors(x, target, where, path)
        t = sch.get("type")
        if t is not None and not any(self.typed(x, k) for k in ([t] if isinstance(t, str) else t)):
            return out + [f"{path}: {x!r} is not of type {t}"]
        if "enum" in sch and x not in sch["enum"]:
            out.append(f"{path}: {x!r} is not one of the enum")
        if "const" in sch and x != sch["const"]:
            out.append(f"{path}: {x!r} is not {sch['const']!r}")
        if isinstance(x, dict):
            out += [f"{path}: {k!r} is required" for k in sch.get("required", []) if k not in x]
            props = sch.get("properties", {})
            for k, v in x.items():
                if k in props:
                    out += self.errors(v, props[k], base, f"{path}/{k}")
                elif sch.get("additionalProperties") is False:
                    out.append(f"{path}: additional property {k!r}")
                elif isinstance(sch.get("additionalProperties"), dict):
                    out += self.errors(v, sch["additionalProperties"], base, f"{path}/{k}")
        if isinstance(x, list):
            if len(x) < sch.get("minItems", 0):
                out.append(f"{path}: fewer than {sch['minItems']} items")
            if sch.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in x}) != len(x):
                out.append(f"{path}: items are not unique")
            if isinstance(sch.get("items"), dict):
                for i, v in enumerate(x):
                    out += self.errors(v, sch["items"], base, f"{path}/{i}")
        if isinstance(x, str):
            if len(x) < sch.get("minLength", 0) or len(x) > sch.get("maxLength", len(x)):
                out.append(f"{path}: length out of range")
            if "pattern" in sch and not re.search(sch["pattern"], x):
                out.append(f"{path}: {x!r} does not match {sch['pattern']!r}")
        if isinstance(x, (int, float)) and not isinstance(x, bool):
            if x < sch.get("minimum", x) or x > sch.get("maximum", x):
                out.append(f"{path}: {x} out of range")
        for s in sch.get("allOf", []):
            out += self.errors(x, s, base, path)
        if "anyOf" in sch and all(self.errors(x, s, base, path) for s in sch["anyOf"]):
            out.append(f"{path}: matches none of anyOf")
        if "oneOf" in sch and sum(not self.errors(x, s, base, path) for s in sch["oneOf"]) != 1:
            out.append(f"{path}: does not match exactly one of oneOf")
        if "not" in sch and not self.errors(x, sch["not"], base, path):
            out.append(f"{path}: matches not")
        if "if" in sch:
            branch = sch.get("then") if not self.errors(x, sch["if"], base, path) else sch.get("else")
            out += self.errors(x, branch, base, path) if branch is not None else []
        return out


class Schema(unittest.TestCase):
    """CycloneDX 1.7.2 공식 스키마(CDX_SCHEMA_DIR 에 네 파일, CI 가 SHA-256 을 맞춰 받는다)로 검증한다. 네트워크는 쓰지 않는다.
    jsonschema 가 있으면 그것으로, 없으면 표준 라이브러리 MiniDraft7 로 본다."""

    def setUp(self):
        if not _schema_dir():
            self.skipTest("CDX_SCHEMA_DIR 에 CycloneDX 1.7 스키마 네 파일 없음(CI 는 받는다)")

    def schemas(self):
        return [json.loads(pathlib.Path(_schema_dir(), f).read_text(encoding="utf-8")) for f in SCHEMA_FILES]

    def errors(self, doc):
        try:
            from jsonschema import Draft7Validator
            from referencing import Registry, Resource
            from referencing.jsonschema import DRAFT7
        except ImportError:
            return MiniDraft7(self.schemas()).errors(doc)
        schemas = self.schemas()
        reg = Registry().with_resources([(s["$id"], Resource.from_contents(s, default_specification=DRAFT7)) for s in schemas])
        return [f"{'/'.join(map(str, e.path))}: {e.message}" for e in Draft7Validator(schemas[0], registry=reg).iter_errors(doc)]

    def test_every_kind_fits(self):
        self.assertEqual(self.errors(cdx.build(ALL_KINDS, META)), [])

    def test_a_real_run_fits(self):
        out = os.path.join(tempfile.mkdtemp(prefix="pqproof-cdx-schema-"), "inv")
        self.addCleanup(shutil.rmtree, os.path.dirname(out), True)
        prove.inventory(str(PROOF / "examples" / "classic"), prove.Params({}), out, quiet=True)
        self.assertEqual(self.errors(json.loads(pathlib.Path(out, "tables", "cbom.cdx.json").read_text(encoding="utf-8"))), [])

    def test_the_schema_is_applied(self):
        doc = cdx.build(ALL_KINDS, META)
        alg_props(comp(doc, "ML-KEM-768"))["nistQuantumSecurityLevel"] = 7
        self.assertTrue(self.errors(doc))
        for bad in ({"ellipticCurve": "secp256r1"}, {"primitive": "no-such-primitive"}, {"no_such_field": 1}):
            with self.subTest(bad=bad):
                doc = cdx.build(ALL_KINDS, META)
                alg_props(comp(doc, "EC-secp256r1", "algorithm")).update(bad)
                self.assertTrue(self.errors(doc))
        doc = cdx.build(ALL_KINDS, META)
        del doc["specVersion"]
        self.assertTrue(self.errors(doc))


if __name__ == "__main__":
    unittest.main()
