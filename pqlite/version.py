# Editing a rule file (RULESET_FILES) changes the ruleset hash: follow CONTRIBUTING.md 'Changing a rule'.
# python3 -I -B pqlite/version.py --ruleset-json  prints sha256, files and comment_free for a new scan/ruleset.json record
# python3 -I -B pqlite/version.py --alias         comment-only change: records the current hash as an alias (else exit 1)
"""Tool version, ruleset version and hash, and evidence format version for PQ-Proof."""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repo root, or pqproof/_tool when installed
FORMAT_VERSION = 5
FORMAT_READS = (1, 2, 3, 4, 5)
# Keep files used only by old rulesets: --verify recomputes old receipts' ruleset hashes.
TOOL_NAMES = {
    "scan/cbom-scan.sh": "cbom-scan.sh",
    "scan/residue.sh": "residue",
    "scan/test-paths.ere": "test-paths.ere",
    "pqlite/scan.py": "pqlite/scan.py",
    "pqlite/verify.py": "pqlite/verify.py",
    "pqlite/allowlist.py": "pqlite/allowlist.py",
    "pqlite/rules.py": "pqlite/rules.py",
    "pqlite/tlsprobe.py": "pqlite/tlsprobe.py",
    "pqlite/skipdirs.py": "pqlite/skipdirs.py",
    "scan/skip-dirs": "skip-dirs",
    "scan/profiles.json": "profiles",
    "pqlite/impl.py": "pqlite/impl.py",
    "scan/kat-kpqc.json": "kat-kpqc",
    "scan/kat": "kat-excerpts",
}
RULESET_FILES = tuple((p, TOOL_NAMES[p]) for p in (
    "scan/cbom-scan.sh", "scan/residue.sh", "scan/test-paths.ere", "pqlite/scan.py", "pqlite/verify.py", "pqlite/allowlist.py",
    "pqlite/rules.py", "pqlite/tlsprobe.py", "pqlite/skipdirs.py", "scan/skip-dirs", "scan/profiles.json", "pqlite/impl.py",
    "scan/kat-kpqc.json", "scan/kat"))
RULESET_JSON = os.path.join(ROOT, "scan", "ruleset.json")
_VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.M)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def path_sha256(path):
    """규칙 파일의 해시. 파일이면 SHA-256, 폴더(scan/kat)면 그 아래 *.json 마다 '상대 경로\0sha256\n' 을 경로 순으로 이은 SHA-256
    (NOTICE 같은 다른 파일은 판정에 쓰지 않아 넣지 않는다), 없으면 None."""
    if os.path.isfile(path):
        return _sha256_file(path)
    if not os.path.isdir(path):
        return None
    found = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames.sort()
        for n in filenames:
            if n.endswith(".json"):
                full = os.path.join(dirpath, n)
                found.append((os.path.relpath(full, path).replace(os.sep, "/"), full))
    h = hashlib.sha256()
    for rel, full in sorted(found):
        h.update(f"{rel}\0{_sha256_file(full)}\n".encode("utf-8"))
    return h.hexdigest()


# Comment-free hash: a comment-only edit keeps the ruleset name and adds the new hash to its aliases (--alias).
# Python drops every comment token. Shell drops only top-level comment lines and blank lines (outside quotes and heredocs), so trailing shell comments stay in the hash. test-paths.ere and skip-dirs drop the '#' and blank lines their readers skip. JSON and scan/kat are hashed byte for byte.
_HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")


def _python_without_comments(text):
    import io
    import tokenize
    cut, inside = {}, set()
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.COMMENT:
            cut[tok.start[0]] = tok.start[1]
        elif tok.end[0] > tok.start[0] and tok.type not in (tokenize.NEWLINE, tokenize.NL):
            inside.update(range(tok.start[0] + 1, tok.end[0] + 1))  # lines 2+ of a multi-line string, blank ones included, are string content
    out = []
    for row, raw in enumerate(text.split("\n"), 1):
        line = raw[:cut[row]].rstrip() if row in cut else raw
        if row in inside:
            out.append(line)
        elif line.strip():
            out.append(line.rstrip())
    return "\n".join(out)


def _shell_scan(line, quote, heredocs):
    """한 줄을 읽고 줄 끝의 따옴표 상태를 돌려준다. 따옴표 밖에서 만난 heredoc 시작(<<EOF)은 heredocs 에 더한다."""
    j, n = 0, len(line)
    while j < n:
        c = line[j]
        if quote == "'":
            quote = None if c == "'" else quote
        elif quote in ('"', "$'"):
            if c == "\\":
                j += 1
            elif c == quote[-1]:
                quote = None
        elif c == "\\":
            j += 1
        elif c == "#" and (j == 0 or line[j - 1] in " \t;|&()"):
            break  # a trailing comment: quotes inside it do not count
        elif c in "'\"":
            quote = c
        elif c == "$" and line[j + 1:j + 2] == "'":
            quote, j = "$'", j + 1
        elif line.startswith("<<", j) and not line.startswith("<<<", j):
            m = _HEREDOC.match(line, j)
            if m:
                heredocs.append((m[3], m[1] == "-"))
                j = m.end()
                continue
        j += 1
    return quote


def shell_comment_lines(text):
    """셸 글에서 빼는 줄 번호(1부터): 맨 위 수준의 '#' 줄(첫 줄 #! 은 남긴다)과 빈 줄."""
    drop, quote, pending, active = [], None, [], None
    for row, line in enumerate(text.split("\n"), 1):
        if active:
            if (line.lstrip("\t") if active[1] else line) == active[0]:
                active = pending.pop(0) if pending else None
            continue
        if quote is None and (not line.strip() or (line.lstrip().startswith("#") and not (row == 1 and line.startswith("#!")))):
            drop.append(row)
            continue
        quote = _shell_scan(line, quote, pending)
        if quote is None and pending:
            active = pending.pop(0)
    return drop


def comment_free_text(path):
    """규칙 파일에서 주석을 뺀 글(바이트). 주석이 없는 꼴(JSON 등)은 파일 바이트 그대로."""
    with open(path, "rb") as f:
        raw = f.read()
    name = os.path.basename(path)
    if not (name.endswith((".py", ".sh", ".ere")) or name == "skip-dirs"):
        return raw
    text = raw.decode("utf-8")
    if name.endswith(".py"):
        return _python_without_comments(text).encode("utf-8")
    if name.endswith(".sh"):
        drop = set(shell_comment_lines(text))
        return "\n".join(line for row, line in enumerate(text.split("\n"), 1) if row not in drop).encode("utf-8")
    return "\n".join(line for line in text.split("\n") if line.strip() and not line.startswith("#")).encode("utf-8")


def comment_free_sha256(path):
    """주석을 뺀 해시. 폴더(scan/kat)는 path_sha256 과 같고, 없으면 None."""
    if os.path.isfile(path):
        return hashlib.sha256(comment_free_text(path)).hexdigest()
    return path_sha256(path)


def tool_version():
    """__version__ 를 소스 파일에서 읽는다: 저장소면 src/pqproof/__init__.py, 설치본이면 pqproof/_tool 바로 위 __init__.py."""
    for p in (os.path.join(ROOT, "src", "pqproof", "__init__.py"), os.path.join(os.path.dirname(ROOT), "__init__.py")):
        try:
            with open(p, encoding="utf-8") as f:
                m = _VERSION_RE.search(f.read())
        except OSError:
            continue
        if m:
            return m[1]
    return "0+unknown"


def ruleset_digest(digests, paths=None):
    """{저장소 경로: sha256 또는 None} → 규칙 묶음 해시. 줄마다 '경로\0sha256\n'(없으면 none)을 경로 순으로 이어 SHA-256.
    paths: 묶음에 드는 경로(기본은 지금 RULESET_FILES). 옛 묶음은 그 묶음의 파일 목록으로 계산한다."""
    h = hashlib.sha256()
    for path in sorted(paths if paths is not None else (p for p, _ in RULESET_FILES)):
        h.update(f"{path}\0{digests.get(path) or 'none'}\n".encode("utf-8"))
    return h.hexdigest()


def ruleset_paths(name, path=RULESET_JSON):
    """규칙 묶음 이름('2', '1+modified')의 파일 경로 목록. '+modified' 는 앞 이름의 목록을 쓴다. 기록에 없거나 목록이 없으면
    지금 RULESET_FILES."""
    base = str(name or "").split("+", 1)[0]
    files = (ruleset_entries(path)[1].get(base) or {}).get("files")
    if isinstance(files, list) and files and all(isinstance(f, dict) and f.get("path") in TOOL_NAMES for f in files):
        return sorted(f["path"] for f in files)
    return sorted(p for p, _ in RULESET_FILES)


def ruleset_from_tools(tools, name=None, path=RULESET_JSON):
    """receipt.json 의 tools[] 에서 규칙 파일 해시를 골라 규칙 묶음 해시를 다시 계산한다(--verify 가 쓴다).
    name: 증적의 ruleset_version. 그 묶음의 파일 목록으로 계산한다(없으면 지금 목록)."""
    by_name = {t.get("name"): t.get("sha256") for t in tools}
    paths = ruleset_paths(name, path) if name is not None else sorted(p for p, _ in RULESET_FILES)
    return ruleset_digest({p: by_name.get(TOOL_NAMES[p]) for p in paths}, paths)


def current_ruleset_files(root=ROOT):
    """지금 규칙 파일의 [{"path", "sha256"}](경로 순, 없는 파일은 sha256 None)."""
    return [{"path": p, "sha256": path_sha256(os.path.join(root, *p.split("/")))} for p, _ in sorted(RULESET_FILES)]


def current_ruleset_sha256(root=ROOT):
    return ruleset_digest({f["path"]: f["sha256"] for f in current_ruleset_files(root)})


def current_comment_free(root=ROOT):
    """지금 규칙 파일의 주석을 뺀 해시: {"sha256": 묶음 해시, "files": [{"path", "sha256"}]}."""
    files = [{"path": p, "sha256": comment_free_sha256(os.path.join(root, *p.split("/")))} for p, _ in sorted(RULESET_FILES)]
    return {"sha256": ruleset_digest({f["path"]: f["sha256"] for f in files}), "files": files}


def ruleset_entries(path=RULESET_JSON):
    """scan/ruleset.json 의 묶음 기록: (current, {이름: {"sha256", "since", "verdict_impact", "files", "aliases", "comment_free"}}).
    aliases: 주석만 고친 판의 해시 목록(규칙 묶음 5부터), comment_free: 그 묶음의 주석을 뺀 해시({"sha256", "files"}).
    새 꼴은 이름마다 객체({"sha256": …, "since": "0.1.0", "verdict_impact": "yes"|"no", "files": [{"path", "sha256"}]}),
    옛 꼴은 이름마다 sha256 문자열이다(그때 다른 칸은 None). 못 읽으면 (None, {})."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        out = {}
        for k, v in data["versions"].items():
            if isinstance(v, str):
                out[str(k)] = {"sha256": v, "since": None, "verdict_impact": None, "files": None, "aliases": [], "comment_free": None}
            else:
                out[str(k)] = {"sha256": str(v["sha256"]), "since": v.get("since"), "verdict_impact": v.get("verdict_impact"),
                               "files": v.get("files"), "aliases": [str(a["sha256"]) for a in v.get("aliases") or []],
                               "comment_free": v.get("comment_free")}
        return str(data["current"]), out
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None, {}


def ruleset_history(path=RULESET_JSON):
    """scan/ruleset.json 의 (current, {이름: sha256}). 못 읽으면 (None, {})."""
    current, entries = ruleset_entries(path)
    return current, {k: v["sha256"] for k, v in entries.items()}


def ruleset_hashes(path=RULESET_JSON):
    """{이름: 그 이름으로 받는 해시들(기록 해시와 별칭)}."""
    return {k: {v["sha256"], *v["aliases"]} for k, v in ruleset_entries(path)[1].items()}


def ruleset_label(digest, path=RULESET_JSON):
    """실행에 쓴 규칙 묶음의 이름: 기록된 해시나 별칭이면 그 이름, 아니면 '<현재 이름>+modified'(RESIDUE·CBOM_SCAN 을 바꿨거나 파일을 고쳤다)."""
    current, _ = ruleset_history(path)
    for name, hashes in ruleset_hashes(path).items():
        if digest in hashes:
            return name
    return f"{current or '0'}+modified"


def add_alias(root=ROOT, path=RULESET_JSON):
    """주석만 고친 지금 규칙 파일을 현재 묶음의 별칭으로 적는다. (종료 코드, 알림)."""
    current, entries = ruleset_entries(path)
    raw = current_ruleset_sha256(root)
    if raw in ruleset_hashes(path).get(current, set()):
        return 0, f"ruleset {current} already records {raw}"
    want = (entries.get(current) or {}).get("comment_free") or {}
    now = current_comment_free(root)
    if not want or want.get("sha256") != now["sha256"]:
        old = {f["path"]: f["sha256"] for f in want.get("files") or []}
        moved = [f["path"] for f in now["files"] if old.get(f["path"]) != f["sha256"]]
        return 1, (f"more than comments changed since ruleset {current} ({', '.join(moved) or 'no comment-free record'}): "
                   "add a new ruleset name (CONTRIBUTING.md, Changing a rule)")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    data["versions"][current].setdefault("aliases", []).append({"sha256": raw, "files": current_ruleset_files(root)})
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    return 0, f"ruleset {current}: only comments changed, recorded {raw} as an alias"


def describe():
    current, _ = ruleset_history()
    return f"pqproof {tool_version()} (ruleset {current or 'unknown'}, evidence format {FORMAT_VERSION})"


def main(argv):
    if argv[:1] == ["--ruleset"]:
        print(current_ruleset_sha256())
        return 0
    if argv[:1] == ["--ruleset-json"]:
        print(json.dumps({"sha256": current_ruleset_sha256(), "files": current_ruleset_files(), "comment_free": current_comment_free()},
                         indent=1))
        return 0
    if argv[:1] == ["--alias"]:
        code, msg = add_alias()
        print(msg, file=sys.stderr if code else sys.stdout)
        return code
    print(describe())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
