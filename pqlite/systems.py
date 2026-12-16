"""SYSTEMS=<파일>: 검사 트리의 경로와 TLS 대상을 정보시스템·서비스 이름으로 묶는다(KISA 가이드 초안 K3·K7·K15·K16).

판정은 바꾸지 않는다. CBOM 행·CycloneDX 컴포넌트·허용 목록 항목·TLS 대상에 시스템 이름을 달고, 증적에 시스템별 집계 한 표를 남긴다.

    {"systems": [{"name": "결제 API", "paths": ["services/pay/**"], "tls": ["pay.example.com:443"],
                  "owner": "결제팀", "plan": "2027-06 ML-KEM 전환 완료 목표"}]}

경로 글롭은 EXCLUDE 와 같은 규칙(pqlite/allowlist.py path_match, '**' 포함)이고, 한 경로가 여러 시스템에 맞으면 파일에서 먼저 적은
시스템이다. 어디에도 맞지 않으면 UNASSIGNED. 파일은 신뢰 경계 밖 입력이라 크기·칸·꼴이 틀리면 SystemsError(사용법 오류)로 멈춘다.
표준 라이브러리만 쓴다.
"""
import fnmatch
import functools
import json
import os
import re
import unicodedata


def _sibling(name):
    import importlib.util
    import sys
    if f"pqlite_{name}" in sys.modules:
        return sys.modules[f"pqlite_{name}"]
    spec = importlib.util.spec_from_file_location(f"pqlite_{name}", os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    # tlsprobe 의 @dataclass 가 sys.modules[cls.__module__] 를 찾는다(없으면 3.9~3.14 에서 AttributeError)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


if __package__:
    from . import allowlist as al
    from . import tlsprobe
else:  # pqlite/receipt.py 를 스크립트로 돌릴 때 이 파일도 파일로 읽힌다(sys.path 를 건드리지 않는다)
    al, tlsprobe = _sibling("allowlist"), _sibling("tlsprobe")

MAX_BYTES = 1 << 20
MAX_SYSTEMS = 1000
MAX_ITEMS = 200  # 시스템 하나의 paths·tls 각각
MAX_TOTAL = 5000  # 파일 전체의 paths+tls: CBOM 행마다 글롭을 다 대 보므로 값이 실행 시간을 정한다
UNASSIGNED = "(미지정)"
FIELDS = ("name", "paths", "tls", "owner", "plan")
CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")  # pqlite/allowlist.py CONTROL 과 같은 범위(방향 제어 문자로 이름을 꾸미지 못하게)
SURROGATE = re.compile("[\ud800-\udfff]")  # JSON 의 짝 없는 \ud800 같은 값은 UTF-8 로 쓸 수 없어 표·증적을 쓰다 멈춘다
SCAN_SAFE = re.compile(r"[A-Za-z0-9._/-]")  # pqlite/scan.py PATH_SAFE 의 글자들
KEYSTORE_LOC = re.compile(r"(.+?\.(?:jks|keystore|truststore|p12|pfx|jceks|bks))#")  # scan/cbom-scan.sh scan_keys 의 키스토어 이름
SSH_LOC = re.compile(r"(.+?)(?::[0-9]+)?#[0-9]+")
HOSTPORT = re.compile(r"[A-Za-z0-9_.\[\]:-]+:[0-9]{1,5}")  # prove.py TARGET 의 주소 부분과 같은 꼴
RANGES = re.compile(r":[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$")
ALLOWED_PREFIX = "허용 목록 #"  # pqlite/rules.py merge_cbom 이 허용 목록으로 남긴 행의 사유 앞머리
# tables/cbom-fixed.csv 판정 칸(pqlite/rules.py STATUS_LABEL)에서 집계가 쓰는 세 낱말. --verify 가 표에서 집계를 다시 만들 때 쓴다
STATUS_FROM_LABEL = {"막음": "block", "검토 필요": "review", "허용": "allow"}


# 이름은 CSV 칸(표 프로그램이 = + - @ 로 시작하는 칸을 수식으로 읽는다)과 CycloneDX additionalContext('k=v; k=v')에 들어간다
NAME_BAD = re.compile(r"^(?:[=+\-@])|(?:[;=])")


class SystemsError(ValueError):
    pass


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise SystemsError(f"같은 칸 이름이 두 번 나온다: {k!r}")
        out[k] = v
    return out


def _text(v, where, limit):
    if not isinstance(v, str) or not v.strip():
        raise SystemsError(f"{where} 는 비지 않은 글이어야 한다")
    if CONTROL.search(v) or SURROGATE.search(v) or len(v) > limit:
        raise SystemsError(f"{where} 에 제어 문자·짝 없는 서러게이트가 있거나 {limit}자를 넘는다")
    return v.strip()


def _texts(v, where, limit=300):
    if v is None:
        return []
    if not isinstance(v, list):
        raise SystemsError(f"{where} 는 글 배열이어야 한다")
    if len(v) > MAX_ITEMS:
        raise SystemsError(f"{where} 가 {MAX_ITEMS}개를 넘는다")
    return [_text(x, f"{where}[{i}]", limit) for i, x in enumerate(v)]


def load(raw):
    """파일 바이트 → 시스템 목록 [{"name", "paths", "tls", "owner", "plan"}](파일 순서). 틀리면 SystemsError."""
    if len(raw) > MAX_BYTES:
        raise SystemsError(f"파일이 {MAX_BYTES} 바이트를 넘는다")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except UnicodeDecodeError as e:
        raise SystemsError(f"UTF-8 이 아니다({e.reason})") from None
    except json.JSONDecodeError as e:
        raise SystemsError(f"JSON 이 아니다({e.msg}, {e.lineno}줄 {e.colno}칸)") from None
    except (RecursionError, MemoryError):  # 파이썬 3.11 까지의 json 은 깊은 중첩에서 RecursionError 를 낸다
        raise SystemsError("JSON 중첩이 너무 깊거나 크다") from None
    except ValueError as e:  # 4300자리를 넘는 정수(int 변환 한도, 파이썬 3.11+) 등
        raise SystemsError(f"JSON 값을 읽지 못한다({str(e)[:120]})") from None
    if not isinstance(data, dict) or set(data) != {"systems"} or not isinstance(data["systems"], list):
        raise SystemsError('맨 위는 {"systems": [...]} 하나여야 한다')
    if len(data["systems"]) > MAX_SYSTEMS:
        raise SystemsError(f"시스템이 {MAX_SYSTEMS}개를 넘는다")
    out, seen, owner_of, total = [], set(), {}, 0
    for i, s in enumerate(data["systems"]):
        where = f"systems[{i}]"
        if not isinstance(s, dict):
            raise SystemsError(f"{where} 는 객체여야 한다")
        extra = sorted(k for k in s if k not in FIELDS)
        if extra:
            raise SystemsError(f"{where} 의 모르는 칸 {', '.join(extra)[:120]} (쓸 수 있는 칸: {', '.join(FIELDS)})")
        name = _text(s.get("name"), f"{where}.name", 100)
        if name == UNASSIGNED:
            raise SystemsError(f"{where}.name {UNASSIGNED} 은 시스템에 안 걸린 위치를 뜻하는 이름이라 쓸 수 없다")
        if NAME_BAD.search(name):
            raise SystemsError(f"{where}.name 은 = + - @ 로 시작하거나 ; = 를 담을 수 없다(표 수식·CycloneDX 칸 주입): {name!r}")
        key = unicodedata.normalize("NFC", name)  # 화면에서 같아 보이는 NFC·NFD 이름을 한 이름으로 본다
        if key in seen:
            raise SystemsError(f"시스템 이름이 두 번 나온다: {name!r}")
        seen.add(key)
        paths = []
        for j, raw in enumerate(_texts(s.get("paths"), f"{where}.paths")):
            p = al.Exclusions.norm(raw)
            if p.startswith("/") or ".." in p.split("/"):
                raise SystemsError(f"{where}.paths[{j}] 는 검사 트리 안의 상대 글롭이어야 한다(/ 로 시작하거나 .. 가 있음): {p!r}")
            if any(seg in ("", ".") for seg in p.split("/")):  # 트리 상대 경로에는 빈 구간·'.' 이 없어 아무 데도 맞지 않는다
                raise SystemsError(f"{where}.paths[{j}] 에 빈 구간이나 '.' 이 있다(정규화한 값 {p!r})")
            # 역순 범위([z-a])는 파이썬 3.9~3.10 의 fnmatch 에서 re.error, 3.11+ 에서는 빈 범위라 판마다 다르게 읽힌다
            if _reversed_range(p):
                raise SystemsError(f"{where}.paths[{j}] 에 시작이 끝보다 큰 대괄호 범위가 있다: {p!r}")
            try:
                _matcher(p)
            except re.error as e:
                raise SystemsError(f"{where}.paths[{j}] 를 글롭으로 읽지 못한다({e}): {p!r}") from None
            paths.append(p)
        tls = []
        for j, raw in enumerate(_texts(s.get("tls"), f"{where}.tls", 300)):
            if not HOSTPORT.fullmatch(raw):
                raise SystemsError(f"{where}.tls[{j}] 는 host:port 여야 한다: {raw!r}")
            t = raw.lower()  # 호스트 이름은 대소문자를 가리지 않는다(TLS_TARGETS 주소도 소문자로 대 본다)
            if t in owner_of:  # 한 대상은 첫 시스템에만 붙으므로 두 번째 기록은 조용히 버려진다
                raise SystemsError(f"{where}.tls[{j}] {t} 는 {owner_of[t]!r} 에도 적혀 있다")
            owner_of[t] = name
            tls.append(t)
        total += len(paths) + len(tls)
        if total > MAX_TOTAL:
            raise SystemsError(f"paths 와 tls 가 모두 {MAX_TOTAL}개를 넘는다")
        out.append({"name": name, "paths": paths, "tls": tls,
                    "owner": _text(s["owner"], f"{where}.owner", 500) if s.get("owner") is not None else None,
                    "plan": _text(s["plan"], f"{where}.plan", 500) if s.get("plan") is not None else None})
    return out


def _reversed_range(p):
    """글롭의 대괄호 묶음(fnmatch 규칙: 맨 앞 ! 와 ] 는 글자)에 시작 > 끝인 범위가 있는가."""
    i = 0
    while i < len(p):
        if p[i] != "[":
            i += 1
            continue
        j = i + 1
        j += p[j:j + 1] == "!"
        j += p[j:j + 1] == "]"
        end = p.find("]", j)
        if end < 0:
            return False
        body = p[i + 1:end].removeprefix("!")
        k = 0
        while k < len(body):
            if k + 2 < len(body) and body[k + 1] == "-":
                if body[k] > body[k + 2]:
                    return True
                k += 3
            else:
                k += 1
        i = end + 1
    return False


@functools.lru_cache(maxsize=None)
def _matcher(p):
    """al.path_match(p, rel) 과 같은 판정을 하는 함수. 글롭을 한 번만 정규식으로 바꾼다: fnmatch 의 캐시(파이썬 3.9 는 256개)를 넘는
    글롭 수에서는 행마다 다시 컴파일해 수천 배 느려진다(2차 교차 리뷰 실측). 글롭 수는 load 가 MAX_TOTAL 로 막는다.
    scan.py 는 [A-Za-z0-9._/-] 밖 글자를 ? 로 바꾼 경로를 쓰므로(pqlite/scan.py PATH_UNSAFE), ? 가 든 경로에는 글롭의 그런 글자를
    글자 그대로의 ? 에만 맞게 바꾼 글롭도 대 본다(폴더 규칙은 원래 글롭으로 정한다)."""
    plain = _glob_matcher(p)
    masked, literal = _mask(p)
    if literal == p:
        return plain
    other = _glob_matcher(masked, literal, not al.GLOB.search(p))
    return lambda rel: plain(rel) or ("?" in rel and other(rel))


def _mask(p):
    """(글롭, 글자 비교용 글): 대괄호 묶음 밖의 * ? 와 안전한 글자는 그대로, 나머지 글자는 글롭에서 [?](글자 ? 하나), 글자 비교용
    글에서 ? 로. 대괄호 묶음 안은 바꾸지 않는다(범위 끝이 바뀌어 역순이 되지 않게)."""
    glob, literal, i = [], [], 0
    while i < len(p):
        if p[i] == "[":
            j = i + 1
            j += p[j:j + 1] == "!"
            j += p[j:j + 1] == "]"
            end = p.find("]", j)
            if end >= 0:
                glob.append(p[i:end + 1])
                literal.append(p[i:end + 1])
                i = end + 1
                continue
        c = p[i]
        safe = c in "*?" or SCAN_SAFE.fullmatch(c)
        glob.append(c if safe else "[?]")
        literal.append(c if safe else "?")
        i += 1
    return "".join(glob), "".join(literal)


def _glob_matcher(p, literal=None, folder=None):
    """p 는 fnmatch 글롭, literal 은 그 글롭을 글자로 비교할 때 쓰는 글(기본 p), folder 는 '/' 없는 글롭이 폴더 이름 규칙을 쓰는가."""
    literal = literal or p
    if "/" not in literal:
        rx = re.compile(fnmatch.translate(p))
        folder = not al.GLOB.search(p) if folder is None else folder
        return lambda rel: bool(rx.match(rel.rsplit("/", 1)[-1]) or rx.match(rel)) or (folder and rel.startswith(literal + "/"))
    rx = re.compile(fnmatch.translate(p.replace("**", "*")))
    sub = literal[:-3] if literal.endswith("/**") else None
    return lambda rel: bool(sub is not None and (rel.startswith(sub + "/") or rel == sub)) or bool(rx.match(rel)) \
        or rel == literal or rel.startswith(literal + "/")


def of_path(defs, rel):
    for s in defs:
        if any(_matcher(p)(rel) for p in s["paths"]):
            return s["name"]
    return UNASSIGNED


def spec_addr(spec):
    """TLS_TARGETS 한 칸('host:port@이름#CA')의 주소 부분, 소문자로(prove.py parse_target 과 같은 자리)."""
    return spec.split("#", 1)[0].split("@", 1)[0].lower()


def glob_matches(p, rel):
    return _matcher(p)(rel)


def loc_path(loc):
    """CBOM 위치의 경로 부분. 꼴은 '경로:줄', 경로, 그리고 scan/cbom-scan.sh 의 '키스토어#별칭[n]'·'키스토어#pem:줄'·'키스토어#rfc:줄'
    (scan_store), SSH 키가 여럿인 파일의 '경로[:줄]#n'(ssh_rows)."""
    loc = loc or ""
    m = KEYSTORE_LOC.match(loc) or SSH_LOC.fullmatch(loc) or re.fullmatch(r"(.+):([0-9]+)", loc)
    return m[1] if m else loc


def of_loc(defs, loc):
    """CBOM 위치의 시스템."""
    return of_path(defs, loc_path(loc))


def of_target(defs, t):
    """TLS 대상(prove.tls_runs 의 한 칸)의 시스템: addr(host:port, 소문자로)가 tls 목록에 있는 첫 시스템."""
    addr = (t.get("addr") or "").lower()
    for s in defs:
        if addr in s["tls"]:
            return s["name"]
    return UNASSIGNED


def unmatched(defs, rels, planned):
    """맞는 파일이 없는 글롭과 TLS_TARGETS 에 없는 주소 [{"system", "kind": paths|tls, "value"}]. rels: 두 트리의 상대 경로,
    planned: TLS_TARGETS 주소(spec_addr). 증적 systems.unmatched 에 남겨 '남은 위치 0'과 '맞는 파일이 없음'을 가른다."""
    planned = set(planned)
    out = []
    for s in defs:
        out += [{"system": s["name"], "kind": "paths", "value": p} for p in s["paths"] if not any(_matcher(p)(r) for r in rels)]
        out += [{"system": s["name"], "kind": "tls", "value": a} for a in s["tls"] if a not in planned]
    return out


def unused(items, inventory=False):
    """unmatched 의 화면 경고 [(한국어, 영어)](판정과 무관)."""
    out = []
    for x in items:
        if x["kind"] == "paths":
            out.append((f"{x['system']}: paths {x['value']} 에 맞는 파일이 없다", f"{x['system']}: no file matches paths {x['value']}"))
        elif inventory:
            out.append((f"{x['system']}: tls {x['value']} 는 인벤토리에서 재지 않는다", f"{x['system']}: tls {x['value']} is not probed by inventory"))
        else:
            out.append((f"{x['system']}: tls {x['value']} 는 TLS_TARGETS 에 없어 재지 않았다",
                        f"{x['system']}: tls {x['value']} is not in TLS_TARGETS, not probed"))
    return out


def of_entry(defs, entry):
    """허용 목록 항목(증적 allowlist.entries 의 한 칸)이 가리키는 파일들의 시스템(겹치지 않게, 처음 나온 순서).
    targets 는 '경로' 또는 '경로:줄 범위'(pqlite/allowlist.py AllowList.record)."""
    names = [of_path(defs, RANGES.sub("", t)) for t in entry.get("targets") or [] if isinstance(t, str)]
    return list(dict.fromkeys(names))


def target_state(t, tls_valid=True):
    """TLS 대상 결과 낱말: pass, fail, unmeasured(이유가 모두 인증서 검증 실패, 또는 b-tls 가 미판정이라 실측을 쓸 수 없음).
    tls_valid: b-tls 가 미판정이 아닌가. 탐침 도구 오류·대조 실패·교차 확인 불일치면 대상 하나의 통과·실패도 믿을 수 없다."""
    if not tls_valid or (t.get("openssl") is not None and not t.get("openssl_agrees")):
        return "unmeasured"
    if t.get("ok"):
        return "pass"
    return "unmeasured" if tlsprobe.only_unverified(t) else "fail"


def summary(defs, rows, targets, tls_valid=True, planned=(), with_tls=True):
    """시스템별 집계 [{name, blocking, allowed, tls, owner, plan}]. rows: 고친 판 CBOM 행 (위치, 판정, 사유). blocking 은 막는 위치 수,
    allowed 는 허용 목록 항목으로 남긴 위치 수(검토 필요로 올린 쓰기 경로 포함). tls: [{target, state}], SYSTEMS 에 적었으나 TLS_TARGETS 에
    없는 주소는 state not_probed, TLS_TARGETS(planned)에 있는데 결과가 없으면(탐침이 대상을 재기 전에 멈춤) unmeasured.
    with_tls=False(인벤토리)면 tls 는 비운다. 미지정 칸은 걸린 것이 있을 때만."""
    acc = {s["name"]: {"block": set(), "allowed": set(), "tls": []} for s in defs}
    acc[UNASSIGNED] = {"block": set(), "allowed": set(), "tls": []}
    for loc, status, reason in rows:
        a = acc[of_loc(defs, loc)]
        if status == "block":
            a["block"].add(loc)
        elif status in ("allow", "review") and (reason or "").startswith(ALLOWED_PREFIX):
            a["allowed"].add(loc)
    for t in targets:
        acc[of_target(defs, t)]["tls"].append({"target": t["target"], "state": target_state(t, tls_valid)})
    measured, planned = {(t.get("addr") or "").lower() for t in targets}, set(planned)
    for s in defs if with_tls else []:
        acc[s["name"]]["tls"] += [{"target": a, "state": "unmeasured" if a in planned else "not_probed"}
                                  for a in s["tls"] if a not in measured]
    meta = {s["name"]: s for s in defs}
    out = []
    for name, a in acc.items():
        if name == UNASSIGNED and not (a["block"] or a["allowed"] or a["tls"]):
            continue
        s = meta.get(name) or {}
        out.append({"name": name, "blocking": len(a["block"]), "allowed": len(a["allowed"]), "tls": a["tls"],
                    "owner": s.get("owner"), "plan": s.get("plan")})
    return out


def record(defs, source, file, file_sha256, rows, targets, entries, tls_valid=True, planned=(), unmatched_items=(), with_tls=True):
    """증적 receipt.json(인벤토리는 inventory.json)의 systems 칸. rows: 고친 판 CBOM (위치, 판정, 사유), targets: tls.targets,
    entries: allowlist.entries, tls_valid: b-tls 가 미판정이 아닌가, planned: TLS_TARGETS 주소, unmatched_items: unmatched().
    --verify 는 사본(file)과 CBOM·TLS 표로 같은 칸을 다시 만들어 맞춘다(pqlite/receipt.py systems_record)."""
    return {"source": source, "file": file, "file_sha256": file_sha256, "systems": defs,
            "summary": summary(defs, rows, targets, tls_valid, planned, with_tls), "unmatched": list(unmatched_items),
            "targets": [{"target": t["target"], "system": of_target(defs, t)} for t in targets],
            "allow_entries": [{"n": e["n"], "systems": of_entry(defs, e)} for e in entries]}


STATE_KO = {"pass": "통과", "fail": "실패", "unmeasured": "미측정", "not_probed": "재지 않음(TLS_TARGETS에 없음)"}
STATE_EN = {"pass": "pass", "fail": "fail", "unmeasured": "not measured", "not_probed": "not probed (not in TLS_TARGETS)"}


def unmatched_text(items):
    """systems.unmatched 한 줄(표 밑 알림). 없으면 빈 글."""
    paths = [f"{x['system']} {x['value']}" for x in items if x["kind"] == "paths"]
    tls = [f"{x['system']} {x['value']}" for x in items if x["kind"] == "tls"]
    return " ".join(([f"맞는 파일이 없는 글롭(남은 위치 0 은 잰 값이 아님): {', '.join(paths)}."] if paths else [])
                    + ([f"재지 않은 TLS 주소: {', '.join(tls)}."] if tls else []))


def tls_text(cell):
    """집계 표의 TLS 칸 한 줄."""
    return ", ".join(f"{x['target']} {STATE_KO.get(x['state'], x['state'])}" for x in cell) or "-"
