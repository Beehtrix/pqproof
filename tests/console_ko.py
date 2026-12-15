"""기본(한국어) 화면 고정물: examples/ 와 impl 답안 몇 가지를 돌린 화면 글을 실행마다 바뀌는 값(시각·걸린 시간·경로·receipt_id·진입점)과 도구 판 번호만
자리 이름으로 바꿔 모은다. tests/fixtures/console-ko.json 은 언어 옵션이 들어가기 전 판으로 찍은 것이고, test_console 이 지금 화면과
줄 단위로 맞춘다: 영어 화면을 넣으면서 한국어 화면이 한 글자도 바뀌지 않았는지.
prove 모듈과 저장소 루트를 인자로 받는다: 다른 판(예: 언어 옵션 전 판)의 prove 로도 같은 화면을 찍을 수 있게.
다시 찍기(한국어 화면을 일부러 바꿀 때만): python3 tests/test_console.py ko-screens"""
import contextlib
import io
import json
import os
import re

TIME = re.compile(r"\([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}[^)]*\)  \[[^\]]*\]")
SECONDS = re.compile(r"[0-9]+\.[0-9]초")
RECEIPT = re.compile(r"receipt_id=[0-9a-f]{64}")
ENTRY = re.compile(r"(?:bash prove\.sh|pqproof)(?= --verify | <)")


def normalize(text, paths, version=None):
    """실행마다 바뀌는 값을 자리 이름으로. paths: {자리 이름: 경로}(긴 경로부터 바꾼다). version: 도구 판(판을 올려도 고정물을 다시 찍지 않게)."""
    pairs = sorted(((p, n) for n, ps in paths.items() for p in {ps, os.path.realpath(ps)}), key=lambda x: -len(x[0]))
    for p, n in pairs:
        text = text.replace(p, n)
    text = TIME.sub("(<time>)  [<machine>]", text)
    text = SECONDS.sub("<s>초", text)
    text = RECEIPT.sub("receipt_id=<id>", text)
    if version:
        text = text.replace(version, "<version>")
        if ".dev" in version:
            # A dev version (X.Y.Z.devN) has no tag, so prove.doc_url points at main; the fixtures keep the release form. Release versions are left alone, so a tag URL that falls back to main fails the match.
            text = text.replace("/pqproof/blob/main/", "/pqproof/blob/v<version>/")
    return ENTRY.sub("<entry>", text)


def screens(prove, root, tmp, cache=None):
    """{사례 이름: 정규화한 화면 글}. tmp: 결과 폴더를 만들 빈 폴더. cache: prove.run 의 cbom-scan 캐시(같은 트리를 다시 재지 않게)."""
    ex = os.path.join(root, "examples")
    classic, pqc = os.path.join(ex, "classic"), os.path.join(ex, "pqc")
    cache = {} if cache is None else cache
    base = {"ALLOW": "none", "RECON": "none"}
    paths = {"<root>": root, "<tmp>": tmp}
    version = prove.ver.tool_version()
    out = {}

    def capture(name, fn):
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            fn(os.path.join(tmp, name))
        out[name] = normalize(e.getvalue() + o.getvalue(), paths, version)

    def pair(name, orig, fixed, env=None, mode="pair"):
        capture(name, lambda d: prove.run(orig, fixed, prove.Params(dict(base, **(env or {})), mode=mode), d, cache))

    pair("pair-pass", classic, pqc)
    pair("pair-fail", classic, classic)
    pair("check-pass", pqc, pqc, mode="check")
    pair("check-fail", classic, classic, mode="check")
    pair("allow-review", classic, classic, {"ALLOW": os.path.join(ex, "allowlist", "unconverted.json"), "REQUIRE_REVIEW": "1"})
    pair("exclude-notes", classic, pqc, {"EXCLUDE": "/srv/data logs/** **"})
    capture("inventory", lambda d: prove.inventory(classic, prove.Params(dict(base)), d))

    impl = prove.impl
    key = impl.build_key(impl.load_manifest(), ["smaug-t/modet", "haetae/mode2"])
    answers = json.loads(impl.dumps(impl.example_answers(key, {"smaug-t/modet": "1.2.0", "haetae/mode2": "1.1.2"})))
    broken = json.loads(json.dumps(answers))
    first = next(k for k, v in sorted(broken["answers"].items()) if k.startswith("smaug-t/modet@1.2.0#") and "ss" in v)
    ss = broken["answers"][first]["ss"]
    broken["answers"][first]["ss"] = ("0" if ss[0] != "0" else "1") + ss[1:]
    for name, doc in (("impl-review", answers), ("impl-fail", broken), ("impl-bad-json", None)):
        path = os.path.join(tmp, name + ".json")
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"format": "pqproof-impl-response/1", ' if doc is None else json.dumps(doc))
        _, _, lines = prove.impl_judge(path, [], prove.Params({}, mode="impl"), os.path.join(tmp, name), quiet=True)
        out[name] = normalize("\n".join(lines) + "\n", paths, version)
    out["env-warnings"] = "\n".join(prove.env_warnings({"REQUIRE_REVEIW": "1", "PQPROOF_OUT": "x", "EXPCT": "kem"})) + "\n"
    return out
