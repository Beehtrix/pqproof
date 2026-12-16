#!/usr/bin/env python3
# run_mutations.py: 심어 둔 결함(mutations.json)을 examples/classic·pqc 사본에 적용하고 PQ-Proof 를 돌려, 항목마다 적힌
# '반드시 잡혀야 하는 결과'와 비교한다. 표준 라이브러리만 쓰고 인터넷을 쓰지 않는다. 작업은 임시 폴더에서만 하고 원본은 읽기만 한다.
#   python3 -I tests/mutations/run_mutations.py                 저장소 루트의 prove.sh 로
#   python3 -I tests/mutations/run_mutations.py --strict        D1·D2 처럼 고치는 중(pending)인 항목도 통과해야 0
#   python3 -I tests/mutations/run_mutations.py --only m01-trust-all,m07-evidence-one-byte --keep
#   PQPROOF_CMD="pqproof" python3 -I tests/mutations/run_mutations.py   깐 패키지 명령으로
#   --root DIR: 도구 루트(prove.sh·examples/ 가 있는 곳). --sarif FILE: sarif.py(기본 <root>/src/pqproof/sarif.py)
#   --spec selfcheck.json: 이 실행기 자체 점검(틀린 기대값은 FAIL, 낡은 고정물은 SKIP 으로 나와 종료 코드 1이어야 한다)
#   --golden tests/golden/verdicts.json: 트리 항목마다 판정·검사 칸·숫자(golden_view)를 고정 기록과 맞춘다. 규칙을 바꿔 하나라도
#     움직이면 FAIL 이다. 일부러 바꾼 것이면 --write-golden 으로 다시 쓰고 CHANGELOG.md 의 '판정 영향' 칸에 같이 적는다.
#     규칙 묶음 이름(ruleset_version)만 다른 것은 사례별 FAIL 이 아니다. golden 요약 맨 위에 한 줄로 알린다(규칙 파일을 고치는 동안
#     모든 사례가 '1+modified' 한 칸 때문에 FAIL 이 되어 진짜 판정 이동이 묻히지 않게)
#   --diff-golden FILE(- 는 화면): golden 과 다른 사례·칸을 Markdown 표로 쓴다. CHANGELOG '판정 영향' 칸의 초안이다
#   kind impl(구현 검증): 도구의 pqlite/impl.py 로 어느 판 구현이라면 낼 답안(example_answers)이나 발췌만 담은 .rsp 를 만들고 impl 의
#     edits(flip·set·drop·top)로 결함을 심은 뒤 'prove.sh --impl judge'(깐 명령은 'pqproof impl judge')로 판정한다. evidence_ops 가
#     있으면 증적을 고친 뒤 --verify 결과를 본다. impl.pq_verify 를 주면 그 글을 --pq-verify 로 넘긴다(env 의 PQ_VERIFY 로 실행 파일을
#     정한다. 시험 묶음은 진짜 pq-verify 를 부르지 않는다). impl 사례는 golden(트리 사례)에 들지 않는다
#   --write-golden FILE: 이번 실행으로 고정 기록을 다시 쓴다. 쓰기 전에 그 파일의 지금 내용과 비교한 요약을 먼저 찍는다
# 상태: PASS · FAIL · SKIP(준비 못 함: 고정물이 낡았거나 의존 도구 없음) · PENDING(고치는 중인 결함, --strict 가 아니면 종료 코드에 안 셈)
# 건너뛴 것은 통과로 세지 않는다: SKIP 이 하나라도 있으면 종료 코드는 1이다.
# 종료: 0 전부 통과 · 1 실패·건너뜀 있음 · 2 사용법 오류
"""Run the planted-defect suite against PQ-Proof and compare each result with the result it must give."""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


class Skip(Exception):
    """준비를 못 했다(고정물이 낡음, 도구 없음). 통과가 아니다."""


# ---------------------------------------------------------------------------------------------
# JSON 경로: a.b.c, list[0], checks[c-classic](id 로 찾기), checks[*](모두)
SEG = re.compile(r"([^.\[\]]+)|\[([^\]]+)\]")


def _segments(path):
    out = []
    for name, idx in SEG.findall(path):
        out.append(("key", name) if name else ("idx", idx))
    return out


def get_path(doc, path):
    cur = [doc]
    for kind, val in _segments(path):
        nxt = []
        for c in cur:
            if kind == "key":
                if isinstance(c, dict) and val in c:
                    nxt.append(c[val])
            elif isinstance(c, list):
                if val == "*":
                    nxt.extend(c)
                elif re.fullmatch(r"-?[0-9]+", val):
                    i = int(val)
                    if -len(c) <= i < len(c):
                        nxt.append(c[i])
                else:
                    nxt.extend(x for x in c if isinstance(x, dict) and x.get("id") == val)
        cur = nxt
    return cur


def set_path(doc, path, value, where=None):
    segs = _segments(path)
    parents = [doc]
    for kind, val in segs[:-1]:
        nxt = []
        for c in parents:
            if kind == "key" and isinstance(c, dict):
                nxt.append(c.setdefault(val, {}))
            elif kind == "idx" and isinstance(c, list):
                if val == "*":
                    nxt.extend(c)
                elif re.fullmatch(r"-?[0-9]+", val):
                    nxt.append(c[int(val)])
                else:
                    nxt.extend(x for x in c if isinstance(x, dict) and x.get("id") == val)
        parents = nxt
    kind, last = segs[-1]
    n = 0
    for p in parents:
        if where and not all(isinstance(p, dict) and p.get(k) == v for k, v in where.items()):
            continue
        if kind == "key" and isinstance(p, dict):
            p[last] = value
            n += 1
        elif kind == "idx" and isinstance(p, list):
            p[int(last)] = value
            n += 1
    return n


def as_number(values):
    if not values:
        return None
    v = values[0]
    if isinstance(v, (list, dict, str)):
        return len(v)
    if isinstance(v, bool):
        return int(v)
    return v


def flat_text(values):
    return "\n".join(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in values)


# RFC 8785 정규형(증적의 정수·문자열·배열·객체). 위조 시험에서 receipt_id 를 다시 계산하는 데만 쓴다
def jcs(v):
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return str(int(v)) if v == int(v) and abs(v) < 1e21 else repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
    return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"


def receipt_id(doc):
    return hashlib.sha256(jcs({k: v for k, v in doc.items() if k != "receipt_id"}).encode("utf-8")).hexdigest()


# 판정 고정 기록(golden): 기계·시각·경로와 상관없이 같은 입력이면 같아야 하는 값만 고른다
def golden_view(code, rec):
    if rec is None:
        return {"exit": code, "receipt": None}
    # check: '확인' 행 수(0.2.0 에서 PQC 로 끝까지 추적한 행이 '참고'로 내려가며 이 수가 움직였는데 golden 에 칸이 없어 못 잡았다)
    side = lambda c: {k: c.get(k) for k in ("blocking", "allowed", "review", "comment_or_test", "tests", "check")}  # noqa: E731

    def java(j):
        if not j:
            return None
        return {"code": {k: v["code"] for k, v in sorted(j["families"].items())}, "expect": dict(sorted(j["expect"].items())),
                "weak_pqc": j["weak_pqc"], "legacy_write": j["legacy_write"], "tests": (j.get("tests") or {}).get("count")}
    a = rec.get("allowlist") or {}
    return {"exit": code, "verdict": rec["verdict"], "checks": {c["id"]: c["status"] for c in rec["checks"]},
            "cbom": {"orig": side(rec["cbom"]["orig"]), "fixed": side(rec["cbom"]["fixed"])},
            "java": {"orig": java(rec["java"]["orig"]), "fixed": java(rec["java"]["fixed"])},
            "weakening": {"deny": len(rec["weakening"]["deny"]), "review": len(rec["weakening"]["review"])},
            "allowlist": {k: a.get(k) for k in ("unreviewed", "unused", "unused_orig_lines", "write_review")},
            "allow_status": sorted(e["status"] for e in a.get("entries", [])),
            "ruleset_version": rec.get("ruleset_version")}


RULESET_FIELD = "ruleset_version"


def golden_changes(want, got, where=""):
    """바뀐 칸 [(칸 경로, golden 값 JSON, 지금 값 JSON)]."""
    if isinstance(want, dict) and isinstance(got, dict):
        out = []
        for k in sorted(set(want) | set(got)):
            out += golden_changes(want.get(k, "<missing>"), got.get(k, "<missing>"), f"{where}.{k}" if where else k)
        return out
    return [] if want == got else [(where, json.dumps(want, ensure_ascii=False), json.dumps(got, ensure_ascii=False))]


def golden_diff(want, got, where=""):
    return [f"{k}: golden {g}, now {n}" for k, g, n in golden_changes(want, got, where)]


def split_ruleset(view):
    """golden 칸에서 규칙 묶음 이름을 떼어 낸다: (이름, 나머지 칸). 사례별 비교는 나머지(판정·검사 상태·숫자)만 한다."""
    if not isinstance(view, dict):
        return None, view
    return view.get(RULESET_FIELD), {k: v for k, v in view.items() if k != RULESET_FIELD}


def golden_compare(golden, views):
    """(옮겨 간 사례 {id: 바뀐 칸 목록}, golden 의 묶음 이름들, 지금 묶음 이름들, golden 에 없는 사례)."""
    moved, rs_gold, rs_now, missing = {}, set(), set(), []
    for cid in sorted(views):
        if cid not in golden:
            missing.append(cid)
            continue
        g_rs, g = split_ruleset(golden[cid])
        n_rs, n = split_ruleset(views[cid])
        rs_gold.add(str(g_rs))
        rs_now.add(str(n_rs))
        rows = golden_changes(g, n)
        if rows:
            moved[cid] = rows
    return moved, rs_gold, rs_now, missing


def golden_summary(golden, views, label="golden"):
    """화면 요약: 묶음 이름 차이는 맨 위 한 줄, 그다음 옮겨 간 사례 수와 사례 x 바뀐 칸."""
    moved, rs_gold, rs_now, missing = golden_compare(golden, views)
    out = []
    if rs_gold != rs_now:
        out.append(f"{label}: ruleset {', '.join(sorted(rs_gold))} in the golden file, {', '.join(sorted(rs_now))} now (rule files changed). "
                   "Cases are compared on verdict, checks and counts only")
    out.append(f"{label}: {len(moved)} of {len(views) - len(missing)} cases moved"
               + (f", {len(missing)} new (no golden entry): {', '.join(missing)}" if missing else ""))
    for cid, rows in moved.items():
        out += [f"  {cid}  {k}: {g} -> {n}" for k, g, n in rows]
    return out


def golden_markdown(golden, views):
    """CHANGELOG '판정 영향' 칸 초안(Markdown): 옮겨 간 사례 x 바뀐 칸 표."""
    moved, rs_gold, rs_now, missing = golden_compare(golden, views)
    n = len(views) - len(missing)
    head = f"**Verdict impact (판정 영향) draft: {'yes' if moved else 'none'}.** {len(moved)} of {n} golden cases moved"
    if rs_gold != rs_now:
        head += f" (ruleset {', '.join(sorted(rs_gold))} in the golden file, {', '.join(sorted(rs_now))} now)"
    lines = [head + ".", ""]
    if moved:
        lines += ["| Case | Field | Golden | Now |", "|---|---|---|---|"]
        esc = lambda x: x.replace("|", "\\|")  # noqa: E731
        for cid, rows in moved.items():
            lines += [f"| `{cid}` | `{k}` | {esc(g)} | {esc(v)} |" for k, g, v in rows]
    if missing:
        lines += ["", "New cases without a golden entry: " + ", ".join(f"`{c}`" for c in missing)]
    return "\n".join(lines) + "\n"


GOLDEN_ABOUT = ("Verdict, check statuses and counts of every tree case in tests/mutations/mutations.json (the two c0x controls are the "
                "plain examples). run_mutations.py --golden fails when any of them moves. Rewrite with --write-golden only for an intended "
                "rule change, and record it in CHANGELOG.md with its verdict impact.")


def write_golden(path, views):
    """고정 기록을 다시 쓴다. 먼저 그 파일의 지금 내용과 비교한 요약을 찍고, 그 뒤에 쓴다."""
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f).get("runs", {})
    except (OSError, ValueError):
        old = None
    if old is None:
        print(f"write-golden: {path} is new ({len(views)} tree cases)")
    else:
        for line in golden_summary(old, views, label="write-golden"):
            print(line)
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"format": "pqproof golden verdicts 1", "about": GOLDEN_ABOUT, "runs": dict(sorted(views.items()))},
                           indent=1, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"wrote {path} ({len(views)} tree cases)")


# ---------------------------------------------------------------------------------------------
class Runner:
    def __init__(self, args):
        self.root = os.path.abspath(args.root)
        self.examples = os.path.abspath(args.examples or os.path.join(self.root, "examples"))
        env_cmd = os.environ.get("PQPROOF_CMD")
        self.cmd = shlex.split(args.cmd or env_cmd) if (args.cmd or env_cmd) else ["bash", os.path.join(self.root, "prove.sh")]
        self.sarif = None if args.no_sarif else os.path.abspath(args.sarif or os.path.join(self.root, "src", "pqproof", "sarif.py"))
        self.strict, self.keep, self.verbose = args.strict, args.keep, args.verbose
        self.own_tmp = args.work is None
        self.work = os.path.abspath(args.work) if args.work else tempfile.mkdtemp(prefix="pqproof-mut-")
        os.makedirs(self.work, exist_ok=True)
        self.receipts = {}
        self.views = {}
        self.timeout = args.timeout

    # 트리 준비
    def tree(self, m, mdir):
        for side in ("orig", "base"):
            if not os.path.isdir(os.path.join(self.examples, m[side])):
                raise Skip(f"example {m[side]!r} not found under {self.examples}")
        orig = os.path.join(self.examples, m["orig"])
        fixed = os.path.join(mdir, "fixed")
        shutil.copytree(os.path.join(self.examples, m["base"]), fixed)
        for e in m.get("edits", []):
            self.edit(fixed, e)
        return orig, fixed

    def text_of(self, e):
        if "text_file" in e:
            p = os.path.join(HERE, e["text_file"])
            if not os.path.isfile(p):
                raise Skip(f"fixture {e['text_file']} missing")
            with open(p, encoding="utf-8") as f:
                return f.read()
        return e.get("text", "")

    def edit(self, root, e):
        path = os.path.join(root, *e["file"].split("/"))
        op = e["op"]
        if op == "symlink":  # 링크만 만든다(대상은 열지 않는다: 트리 밖 절대 경로여도 된다)
            if os.path.lexists(path):
                raise Skip(f"{e['file']} already exists in the base tree")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.symlink(e["target"], path)
            return
        if op == "keypair":  # openssl 로 키와 자체 서명 인증서 한 쌍(file=키, cert=인증서, curve 기본 P-256). 고정 키를 저장소에 두지 않는다
            ossl = os.environ.get("OPENSSL") or shutil.which("openssl")
            cert = os.path.join(root, *e["cert"].split("/"))
            if not ossl:
                raise Skip("openssl not found for a keypair edit")
            if os.path.exists(path) or os.path.exists(cert):
                raise Skip(f"{e['file']} or {e['cert']} already exists in the base tree")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            os.makedirs(os.path.dirname(cert), exist_ok=True)
            r = subprocess.run([ossl, "req", "-x509", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{e.get('curve', 'P-256')}",
                                "-nodes", "-keyout", path, "-out", cert, "-subj", "/CN=test", "-days", "3650"],
                               capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL)
            if r.returncode != 0 or not os.path.isfile(cert):
                raise Skip(f"openssl could not make the keypair: {r.stderr.strip()[-200:]}")
            return
        if op == "add":
            if os.path.exists(path):
                raise Skip(f"{e['file']} already exists in the base tree")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.text_of(e))
            return
        if not os.path.isfile(path):
            raise Skip(f"{e['file']} not found in the base tree")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        if op == "append":
            text += self.text_of(e)
        else:
            n = text.count(e["find"])
            if n != 1:
                raise Skip(f"anchor found {n} times in {e['file']} (fixture is stale): {e['find'][:60]!r}")
            if op == "replace":
                text = text.replace(e["find"], e["replace"])
            elif op == "insert_before":
                k = text.index(e["find"])
                text = text[:k] + self.text_of(e) + text[k:]
            else:
                raise Skip(f"unknown edit op {op}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def allow_file(self, m, mdir):
        if not m.get("allow"):
            return None
        src = os.path.join(HERE, m["allow"])
        if not os.path.isfile(src):
            raise Skip(f"allow-list fixture {m['allow']} missing")
        with open(src, encoding="utf-8") as f:
            data = json.load(f)
        for key, spec in (m.get("allow_set") or {}).items():
            val = spec
            if isinstance(spec, str) and spec.startswith("@"):
                ref_path, _, ref_id = spec[1:].partition(":")
                rec = self.receipts.get(ref_id)
                got = get_path(rec, ref_path) if rec else []
                if not got or not got[0]:
                    raise Skip(f"needs {ref_path} from {ref_id}, which produced no receipt")
                val = got[0]
            if set_path(data, key, val) == 0:
                raise Skip(f"allow_set could not set {key}")
        dst = os.path.join(mdir, "allow.json")
        with open(dst, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        return dst

    def prove(self, orig, fixed, out, env_extra, mode="pair"):
        # PQPROOF_LANG 도 뺀다: 사례의 stdout_contains·stdout_regex 는 기본(한국어) 화면 글을 본다
        env = {k: v for k, v in os.environ.items() if k not in ("ALLOW", "EXCLUDE", "REQUIRE_REVIEW", "TLS_TARGETS", "TLS_TARGETS_ORIG",
                                                                "RECON", "EXPECT", "SCOPE", "CLASSIC", "OUT", "RESIDUE", "EV_NAME",
                                                                "PQPROOF_LANG")}
        env.update({"OUT": out, "ALLOW": "none", "RECON": "none"})
        env.update(env_extra)
        t = time.time()
        try:
            # 한 트리 점검: prove.sh 는 --check, 깐 pqproof 명령은 check 하위 명령
            args = [orig, fixed] if mode != "check" else (["--check"] if self.cmd[-1].endswith("prove.sh") else ["check"]) + [fixed]
            r = subprocess.run(self.cmd + args, env=env, capture_output=True, text=True, errors="replace",
                               timeout=self.timeout, stdin=subprocess.DEVNULL)
        except FileNotFoundError as e:
            raise Skip(f"cannot start {self.cmd[0]}: {e}") from e
        except subprocess.TimeoutExpired as e:
            raise Skip(f"timed out after {self.timeout}s") from e
        return r.returncode, r.stdout + r.stderr, time.time() - t

    def verify(self, out):
        r = subprocess.run(self.cmd + ["--verify", out], capture_output=True, text=True, errors="replace", timeout=self.timeout,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def run_sarif(self, out, mdir):
        if not self.sarif:
            return None
        if not os.path.isfile(self.sarif):
            raise Skip(f"sarif.py not found at {self.sarif} (pass --sarif or --no-sarif)")
        dst = os.path.join(mdir, "result.sarif")
        r = subprocess.run([sys.executable, "-I", "-B", self.sarif, out, "-o", dst], capture_output=True, text=True,
                           errors="replace", timeout=120, stdin=subprocess.DEVNULL)
        doc = None
        if r.returncode == 0 and os.path.isfile(dst):
            with open(dst, encoding="utf-8") as f:
                doc = json.load(f)
        return {"exit": r.returncode, "doc": doc, "log": r.stdout + r.stderr}

    # 증적 조작
    def tamper(self, out, ops):
        def load(rel):
            with open(os.path.join(out, rel), encoding="utf-8") as f:
                return json.load(f)

        def save(rel, doc, indent=1):
            with open(os.path.join(out, rel), "w", encoding="utf-8") as f:
                json.dump(doc, f, ensure_ascii=False, indent=indent)

        for op in ops:
            kind, rel = op["op"], op.get("file")
            if kind == "flip_byte":
                p = os.path.join(out, rel)
                if not os.path.isfile(p):
                    raise Skip(f"{rel} not in the evidence folder")
                with open(p, "rb") as f:
                    data = bytearray(f.read())
                data[op.get("offset", -2)] ^= 1
                with open(p, "wb") as f:
                    f.write(bytes(data))
            elif kind == "json_set":
                if not os.path.isfile(os.path.join(out, rel)):
                    raise Skip(f"{rel} not in the evidence folder")
                doc = load(rel)
                if set_path(doc, op["path"], op["value"], op.get("where")) == 0:
                    raise Skip(f"{rel}: nothing at {op['path']}")
                save(rel, doc)
            elif kind == "rehash_artifact":
                p = os.path.join(out, rel)
                with open(p, "rb") as f:
                    data = f.read()
                sha, size = hashlib.sha256(data).hexdigest(), len(data)
                rec = load("receipt.json")
                hit = 0
                for a in rec.get("artifacts", []):
                    if a.get("path") == rel:
                        a["sha256"], a["bytes"] = sha, size
                        hit += 1

                def walk(o, rel=rel, sha=sha, size=size):
                    nonlocal hit
                    if isinstance(o, dict):
                        if o.get("file") == rel and {"sha256", "bytes"} <= set(o):  # 사본이 기록한 원본 파일 칸(impl.input)도 다시 쓴다
                            o["sha256"], o["bytes"] = sha, size
                        for k in list(o):
                            if isinstance(o[k], str) and o[k] == rel and f"{k}_sha256" in o:
                                o[f"{k}_sha256"] = sha
                                hit += 1
                            walk(o[k])
                    elif isinstance(o, list):
                        for x in o:
                            walk(x)
                walk(rec)
                if not hit:
                    raise Skip(f"{rel} is not listed in receipt.json")
                save("receipt.json", rec)
            elif kind == "rehash_receipt":
                rec = load("receipt.json")
                rec["receipt_id"] = receipt_id(rec)
                save("receipt.json", rec)
            else:
                raise Skip(f"unknown evidence op {kind}")

    # 구현 검증(kind impl)
    def impl_module(self):
        """도구 쪽 pqlite/impl.py(표준 라이브러리만, 다른 pqlite 모듈을 가져오지 않는다)를 파일로 읽는다."""
        import importlib.util
        path = os.path.join(self.root, "pqlite", "impl.py")
        if not os.path.isfile(path):
            raise Skip("pqlite/impl.py not found in the tool root")
        spec = importlib.util.spec_from_file_location("pqproof_impl_for_mutations", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def console_module(self):
        """도구 쪽 pqlite/console.py(다른 pqlite 모듈을 가져오지 않는다). 그 파일이 없는 옛 판 도구면 None(영어 화면 검사를 하지 않는다)."""
        if not hasattr(self, "_console"):
            import importlib.util
            path = os.path.join(self.root, "pqlite", "console.py")
            self._console = None
            if os.path.isfile(path):
                spec = importlib.util.spec_from_file_location("pqproof_console_for_mutations", path)
                self._console = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(self._console)
        return self._console

    def impl_answer(self, m, mdir):
        """사례의 답안 파일 경로와 --param 인자. impl.as 는 'latest' 또는 판 이름, impl.rsp 를 주면 그 판 발췌만 담은 .rsp."""
        mod, spec = self.impl_module(), m["impl"]
        man = mod.load_manifest(os.path.join(self.root, "scan", "kat-kpqc.json"))
        unknown = [p for p in spec["params"] if p not in man["params"]]
        if unknown:
            raise Skip(f"unknown parameter sets {unknown} (fixture is stale)")
        if "rsp" in spec:
            pid, ver = spec["params"][0], spec["rsp"]
            V = next((v for v in man["params"][pid]["versions"] if v["version"] == ver and v["excerpt"]), None)
            if V is None:
                raise Skip(f"{pid}@{ver} has no excerpt")
            lines = [f"# {spec.get('header', pid)}", ""]
            for rec in V["excerpt"]:
                lines += [f"{k} = {v}" for k, v in rec.items()] + [""]
            path = os.path.join(mdir, "kat.rsp")
            with open(path, "w", encoding="ascii") as f:
                f.write("\n".join(lines))
            return path, (["--param", spec["param_arg"]] if spec.get("param_arg") else [])
        key = mod.build_key(man, spec["params"])
        pick = {}
        for P in key["params"]:
            want = spec.get("as", "latest")
            V = next((v for v in P["versions"] if (v["latest"] if want == "latest" else v["version"] == want)), None)
            if V is None:
                raise Skip(f"{P['id']} has no version {want}")
            pick[P["id"]] = V["version"]
        resp = mod.example_answers(key, pick)
        for e in spec.get("edits", []):
            op, item = e["op"], e.get("item")
            if op != "top" and item not in resp["answers"]:
                raise Skip(f"answer item {item} not found (fixture is stale)")
            if op == "flip":
                resp["answers"][item][e["field"]] = mod._flip_hex(resp["answers"][item][e["field"]])
            elif op == "set":
                resp["answers"][item][e["field"]] = e["value"]
            elif op == "drop":
                del resp["answers"][item]
            elif op == "top":
                resp[e["field"]] = e["value"]
            else:
                raise Skip(f"unknown impl edit op {op}")
        path = os.path.join(mdir, "answers.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(mod.dumps(resp))
        return path, (["--pq-verify", spec["pq_verify"]] if spec.get("pq_verify") else [])

    def prove_impl(self, path, extra, out, env_extra):
        env = {k: v for k, v in os.environ.items() if k not in ("OUT", "PROFILE", "FAIL_ON_REVIEW", "EV_NAME", "PQPROOF_LANG")}
        env.update({"OUT": out})
        env.update(env_extra)
        sub = ["--impl"] if self.cmd[-1].endswith("prove.sh") else ["impl"]
        t = time.time()
        try:
            r = subprocess.run(self.cmd + sub + ["judge", path] + extra, env=env, capture_output=True, text=True, errors="replace",
                               timeout=self.timeout, stdin=subprocess.DEVNULL)
        except FileNotFoundError as e:
            raise Skip(f"cannot start {self.cmd[0]}: {e}") from e
        except subprocess.TimeoutExpired as e:
            raise Skip(f"timed out after {self.timeout}s") from e
        return r.returncode, r.stdout + r.stderr, time.time() - t

    # 기대값 비교
    def compare(self, m, code, log, rec, ver, sar):
        exp, bad = m.get("expect", {}), []

        def one_of(v):
            return v if isinstance(v, list) else [v]

        if "exit" in exp and code not in one_of(exp["exit"]):
            bad.append(f"exit {code}, want {exp['exit']}")
        if rec is None and any(k in exp for k in ("verdict", "checks", "checks_not", "min", "max", "eq", "contains")):
            bad.append("no receipt.json")
            return bad
        if rec is not None:
            st = {c.get("id"): c.get("status") for c in rec.get("checks", [])}
            if "verdict" in exp and rec.get("verdict") not in one_of(exp["verdict"]):
                bad.append(f"verdict {rec.get('verdict')}, want {exp['verdict']}")
            if rec.get("verdict") in exp.get("verdict_not", []):
                bad.append(f"verdict {rec.get('verdict')} not allowed")
            for cid, want in exp.get("checks", {}).items():
                if st.get(cid) not in one_of(want):
                    bad.append(f"{cid} {st.get(cid)}, want {want}")
            for cid, deny in exp.get("checks_not", {}).items():
                if st.get(cid) in deny:
                    bad.append(f"{cid} {st.get(cid)} must not be one of {deny}")
            for path, n in exp.get("min", {}).items():
                v = as_number(get_path(rec, path))
                if v is None or v < n:
                    bad.append(f"{path} = {v}, want >= {n}")
            for path, n in exp.get("max", {}).items():
                v = as_number(get_path(rec, path))
                if v is None or v > n:
                    bad.append(f"{path} = {v}, want <= {n}")
            for path, want in exp.get("eq", {}).items():
                got = get_path(rec, path)
                if not got or got[0] != want:
                    bad.append(f"{path} = {got[0] if got else None}, want {want}")
            for path, subs in exp.get("contains", {}).items():
                text = flat_text(get_path(rec, path))
                for s in one_of(subs):
                    if s not in text:
                        bad.append(f"{path} does not mention {s!r}")
            # --lang en 화면이 이 증적의 도구 글을 다 영어로 옮기는지(못 옮긴 줄은 한국어로 돌아가 판정은 그대로지만, 표에 문구를 더할 일이다)
            con = self.console_module()
            for where, text in (con.untranslated(rec) if con else []):
                bad.append(f"--lang en cannot put {where} in English (add the phrase to pqlite/console.py RULES): {text[:160]!r}")
        for s in exp.get("stdout_contains", []):
            if s not in log:
                bad.append(f"output does not mention {s!r}")
        for rx in exp.get("stdout_regex", []):
            if not re.search(rx, log):
                bad.append(f"output does not match {rx!r}")
        for rx in exp.get("stdout_regex_not", []):
            if re.search(rx, log):
                bad.append(f"output matches {rx!r} (silent pass)")
        if "verify_exit" in exp:
            vcode, vlog = ver
            if (exp["verify_exit"] == "nonzero" and vcode == 0) or (exp["verify_exit"] != "nonzero" and vcode != exp["verify_exit"]):
                bad.append(f"--verify exit {vcode}, want {exp['verify_exit']}")
            for s in exp.get("verify_contains", []):
                if s not in vlog:
                    bad.append(f"--verify output does not mention {s!r}")
        want_s = m.get("sarif")
        if want_s and sar is not None:
            if "exit" in want_s:
                if sar["exit"] != want_s["exit"]:
                    bad.append(f"sarif exit {sar['exit']}, want {want_s['exit']}")
            elif sar["doc"] is None:
                bad.append(f"sarif failed: {sar['log'][-300:]}")
            else:
                results = sar["doc"]["runs"][0]["results"]
                for rule, level in want_s.get("rules", {}).items():
                    if not any(r["ruleId"] == rule and r["level"] == level for r in results):
                        bad.append(f"sarif has no {level} result for {rule}")
                for rule in want_s.get("absent", []):
                    if any(r["ruleId"] == rule for r in results):
                        bad.append(f"sarif has a result for {rule}, want none")
                if "max_results" in want_s and len(results) > want_s["max_results"]:
                    bad.append(f"sarif has {len(results)} results, want <= {want_s['max_results']}")
        return bad

    def one(self, m):
        mdir = os.path.join(self.work, m["id"])
        os.makedirs(mdir)
        env = dict(m.get("env") or {})
        out = os.path.join(mdir, "out")
        if m["kind"] == "impl":
            path, extra = self.impl_answer(m, mdir)
            env = {k: v.replace("{mdir}", mdir) for k, v in env.items()}  # 사례 폴더 안 경로(예: 없는 pq-verify)
            code, log, secs = self.prove_impl(path, extra, out, env)
        else:
            orig, fixed = self.tree(m, mdir)
            allow = self.allow_file(m, mdir)
            if allow:
                env["ALLOW"] = allow
            code, log, secs = self.prove(orig, fixed, out, env, m.get("mode", "pair"))
        with open(os.path.join(mdir, "prove.log"), "w", encoding="utf-8") as f:
            f.write(log)
        rec = None
        rp = os.path.join(out, "receipt.json")
        if os.path.isfile(rp):
            with open(rp, encoding="utf-8") as f:
                rec = json.load(f)
            self.receipts[m["id"]] = rec
        if code == 2:
            raise Skip(f"tool usage error (exit 2): {log.strip().splitlines()[-1] if log.strip() else ''}")
        ver = None
        if m["kind"] == "evidence" or m.get("evidence_ops"):
            if rec is None:
                raise Skip("base run produced no receipt.json")
            base_v = self.verify(out)
            if base_v[0] != 0:
                raise Skip(f"untampered evidence already fails --verify: {base_v[1][-200:]}")
            if receipt_id(rec) != rec.get("receipt_id"):
                raise Skip("this runner's RFC 8785 form does not reproduce receipt_id; rehash cases cannot be built")
            self.tamper(out, m.get("evidence_ops", []))
            ver = self.verify(out)
            with open(os.path.join(mdir, "verify.log"), "w", encoding="utf-8") as f:
                f.write(ver[1])
            code_for_compare, rec_for_compare = code, None
        else:
            code_for_compare, rec_for_compare = code, rec
        sar = self.run_sarif(out, mdir) if m.get("sarif") else None
        if m["kind"] == "tree":
            self.views[m["id"]] = golden_view(code, rec)
        return self.compare(m, code_for_compare, log, rec_for_compare, ver, sar), secs


def main(argv=None):
    ap = argparse.ArgumentParser(description="PQ-Proof planted-defect suite")
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(HERE)), help="tool root with prove.sh and examples/")
    ap.add_argument("--examples", default=None, help="folder with classic/ and pqc/ (default <root>/examples)")
    ap.add_argument("--cmd", default=None, help='tool command (default "bash <root>/prove.sh"; env PQPROOF_CMD)')
    ap.add_argument("--sarif", default=None, help="sarif.py to check SARIF output (default <root>/src/pqproof/sarif.py)")
    ap.add_argument("--no-sarif", action="store_true", help="do not check SARIF output (reported in the summary)")
    ap.add_argument("--spec", default=os.path.join(HERE, "mutations.json"), help="mutation list (default: mutations.json next to this file)")
    ap.add_argument("--only", default="", help="comma separated mutation ids")
    ap.add_argument("--strict", action="store_true", help="pending mutations (D1, D2) must pass too")
    ap.add_argument("--work", default=None, help="work folder (default: a new temp folder, removed unless --keep)")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--json", default=None, help="write the results as JSON")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--golden", default=None, help="compare each tree case with this golden file (verdict, checks, counts)")
    ap.add_argument("--write-golden", default=None, help="write the golden file from this run (after an intended rule change); "
                                                        "prints what moved against the file's current content first")
    ap.add_argument("--diff-golden", default=None, help="write the cases and fields that differ from --golden as a Markdown table "
                                                       "(the CHANGELOG verdict-impact draft); - for the screen")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    if a.diff_golden and not a.golden:
        print("--diff-golden needs --golden", file=sys.stderr)
        return 2
    golden = None
    if a.golden:
        with open(a.golden, encoding="utf-8") as f:
            golden = json.load(f).get("runs", {})
    with open(a.spec, encoding="utf-8") as f:
        spec = json.load(f)
    muts = spec["mutations"]
    if a.only:
        want = {x.strip() for x in a.only.split(",") if x.strip()}
        unknown = want - {m["id"] for m in muts}
        if unknown:
            print(f"unknown mutation ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        # allow_set 가 다른 항목의 결과(@경로:id)를 쓰면 그 항목도 먼저 돌린다
        for m in muts:
            if m["id"] in want:
                for v in (m.get("allow_set") or {}).values():
                    if isinstance(v, str) and v.startswith("@") and ":" in v:
                        want.add(v.rsplit(":", 1)[1])
        muts = [m for m in muts if m["id"] in want]
    run = Runner(a)
    rows, t0 = [], time.time()
    print(f"PQ-Proof mutations: {len(muts)} · tool {' '.join(run.cmd)} · work {run.work}")
    for m in muts:
        try:
            bad, secs = run.one(m)
            if golden is not None and m["kind"] == "tree":
                if m["id"] not in golden:
                    bad = bad + [f"no golden entry for {m['id']} in {a.golden} (run with --write-golden after checking it)"]
                else:
                    gd = golden_diff(split_ruleset(golden[m["id"]])[1], split_ruleset(run.views.get(m["id"]))[1])
                    bad = bad + [f"golden {x}" for x in gd[:8]] + ([f"golden: {len(gd) - 8} more differences"] if len(gd) > 8 else [])
            if not bad:
                status = "PASS"
            elif m.get("pending") and not a.strict:
                status = "PENDING"
            else:
                status = "FAIL"
            why = bad
        except Skip as e:
            status, why, secs = "SKIP", [str(e)], 0.0
        rows.append({"id": m["id"], "status": status, "pending": m.get("pending"), "control": bool(m.get("control")),
                     "title": m.get("title"), "title_ko": m.get("title_ko"), "problems": why, "seconds": round(secs, 1)})
        tag = f" [{m['pending']} fix pending]" if m.get("pending") and status != "PASS" else ""
        print(f"{status:<8}{m['id']:<36}{m.get('title_ko') or m.get('title')}{tag}")
        if status != "PASS" or a.verbose:
            for w in why:
                print(f"          - {w}")
    count = {s: sum(1 for r in rows if r["status"] == s) for s in ("PASS", "FAIL", "SKIP", "PENDING")}
    print(f"mutations: PASS {count['PASS']}/{len(rows)} · FAIL {count['FAIL']} · SKIP {count['SKIP']} (not counted as pass) · "
          f"PENDING {count['PENDING']}{' (strict)' if a.strict else ''}" + ("" if run.sarif else " · SARIF not checked (--no-sarif)")
          + f" · {time.time() - t0:.1f}s")
    if golden is not None:
        print(f"golden: compared {sum(1 for m in muts if m['kind'] == 'tree')} tree cases with {a.golden}")
        for line in golden_summary(golden, run.views):
            print(line)
        if a.diff_golden:
            md = golden_markdown(golden, run.views)
            if a.diff_golden == "-":
                print(md, end="")
            else:
                with open(a.diff_golden, "w", encoding="utf-8") as f:
                    f.write(md)
                print(f"wrote {a.diff_golden} (verdict-impact draft)")
    if a.write_golden:
        write_golden(a.write_golden, run.views)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"format": "pqproof mutation results 1", "tool": run.cmd, "strict": a.strict, "sarif_checked": bool(run.sarif),
                       "counts": count, "results": rows}, f, ensure_ascii=False, indent=1)
    if run.own_tmp and not a.keep:
        shutil.rmtree(run.work, ignore_errors=True)  # 이 실행이 mkdtemp 로 만든 자기 폴더만 지운다
    elif a.keep:
        print(f"kept: {run.work}")
    return 0 if count["FAIL"] == 0 and count["SKIP"] == 0 and (count["PENDING"] == 0 or not a.strict) else 1


if __name__ == "__main__":
    sys.exit(main())
