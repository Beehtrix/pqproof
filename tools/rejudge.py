# rejudge.py: 지난 증적 폴더의 트리를 다른 알고리즘 프로필로 다시 판정한다(표준 라이브러리만).
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2 --out <폴더>
"""Re-run the trees from a past evidence folder under another algorithm profile.

Each evidence folder is checked first with ``rc.verify``. The trees named by the
receipt are hashed with the skip rules the run used (``_tree_rules``): a folder
input is read after that hash check, and a zip input needs the original zip,
checked against its recorded SHA-256, because the unpacked copy under ``in/``
leaves out the links in the zip. A tree that is missing, changed, or changes
between the check and the run (format 3 and later) is skipped, never judged.

A folder whose receipt used a custom ``RESIDUE`` script (``tools[]`` version or
``java.residue_kind``), ``TLS_TARGETS``, ``SYSTEMS`` or a ``RECON`` file, or
whose allowlist copy is missing, is skipped with the reason. The allowlist is
restored from its copy in the evidence (``artifacts/allow-list.json``); settings
that were off stay off. For format 1 and 2 inputs, the tree file list from the
old hash walk is compared with the current skip rules: the original tree is
replayed when the lists are the same, and skipped with the reason when they
differ.

Each folder prints one line: old profile and verdict, new profile and verdict,
and the new evidence folder. When the old and new ruleset numbers differ, the
line also prints both. The replay uses the current rules, the current test path
list and today's date for allowlist expiry. The new output folder is claimed
before the replay; a failed replay removes only folders this run created. The
old evidence folder and the rule files are not touched.
"""
import argparse
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import prove  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import rules  # noqa: E402

# Params 를 증적에 적힌 값으로 다시 만들 때 덮어쓰는 환경 변수(프로필은 새 이름으로 따로 넣는다).
_ENV_CLEAR = ("OUT", "PROFILE", "EXPECT", "CLASSIC", "SCOPE", "TLS_VIA", "TLS_TARGETS", "TLS_TARGETS_ORIG",
              "RESIDUE", "ALLOW", "EXCLUDE", "RECON", "REQUIRE_REVIEW", "FAIL_ON_REVIEW", "REQUIRE_RESOLVED",
              "EXPECT_FROM", "REVIEW_MAX_AGE_DAYS", "MAX_FILE_MIB", "EV_NAME", "EXTRA_EV", "SYSTEMS",
              "CBOM_SCAN", "PQ_VERIFY", "PQ_VERIFY_TIMEOUT")
_EXC = (prove.UsageError, OSError, ValueError, KeyError, TypeError, AttributeError)


def load_receipt(folder):
    """증적 폴더의 receipt.json. 먼저 rc.verify 로 스키마·receipt_id·산출물 해시를 확인한다(통과하지 못하면 ValueError)."""
    if not os.path.isdir(folder):
        raise ValueError(f"증적 폴더가 아니다: {folder}")
    if not os.path.isfile(os.path.join(folder, "receipt.json")):
        raise ValueError(f"receipt.json 이 없다: {folder}")
    bad = [what for ok, what in rc.verify(folder) if not ok]
    if bad:
        raise ValueError("증적 검증(--verify)을 통과하지 못했다: " + bad[0].splitlines()[0])
    with open(os.path.join(folder, "receipt.json"), "rb") as f:
        receipt = rc.loads_strict(f.read())
    if not isinstance(receipt, dict):
        raise ValueError("receipt.json 이 JSON 객체가 아니다")
    return receipt


def tree_path(folder, inp, side):
    """다시 해시하고 prove.run 에 넘길 입력 (경로, 까닭). zip 은 링크가 풀리지 않아 해시가 같아도 링크 정보를 잃으므로,
    해시를 확인한 원본 zip 을 그대로 넘긴다. 폴더 입력은 증적에 적힌 입력 경로만 쓴다."""
    path = inp.get("path") or ""
    if inp.get("kind") == "zip":
        root = inp.get("root") or ""
        tree = os.path.join(folder, *root.split("/")) if root else ""
        # startswith("in/") 만으로는 in/../../x 가 통과한다. 실제 경로가 <증적>/in 아래인지 확인하고,
        # in 이 증적 밖을 가리키는 링크면 in/../artifacts 같은 경로가 통과하므로 함께 거부한다
        in_dir = os.path.join(folder, "in")
        if (not root.startswith("in/") or not os.path.isdir(tree) or os.path.islink(tree)
                or os.path.realpath(in_dir) != os.path.join(os.path.realpath(folder), "in")
                or not prove.within(tree, in_dir)):
            return None, None, f"inputs.{side}: zip 입력을 푼 트리 {root} 가 증적 안 in/ 아래에 없다"
        want = inp.get("zip_sha256")
        if not path or not want or not os.path.isfile(path) or os.path.islink(path) or prove.sha256_file(path) != want:
            return None, None, (f"inputs.{side}: 원래 zip 이 없거나 바뀌었다({path or '(비움)'}). 풀어 둔 사본만으로는 zip 안 링크를 "
                                "되살릴 수 없어 다시 판정하지 않는다")
        return tree, path, None
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return None, None, f"inputs.{side}: 입력 경로가 없다: {path or '(비움)'}"
    return path, path, None


def check_tree(folder, receipt, side):
    """트리가 증적에 적힌 해시와 같으면 (해시를 잰 트리, prove.run 입력), 아니면 (None, None, 까닭). 바뀐 트리는 판정하지 않는다.
    형식 1·2 증적은 예전 해시와 지금 skip 규칙의 파일 목록이 다르면 건너뛴다(같으면 원래 트리를 그대로 다시 판정한다)."""
    inputs = receipt.get("inputs") or {}
    if side not in inputs or not isinstance(inputs[side], dict):
        return None, None, f"inputs.{side} 칸이 없다"
    inp = inputs[side]
    tree, run_in, why = tree_path(folder, inp, side)
    if why:
        return None, None, why
    try:
        skip = rc._tree_rules(folder, receipt)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return None, None, f"inputs.{side}: skip-dirs 사본을 읽을 수 없다 ({e})"
    files = rc.tree_files(tree, skip)
    got = rc.tree_sha256(files)
    want = inp.get("tree_sha256")
    if got != want:
        return None, None, f"inputs.{side}: 트리 해시가 다르다(지금 {got}, 증적은 {want})"
    if rc.format_version(receipt) < 3:
        current = rc.tree_files(tree, prove.skipdirs.load())
        if current != files:
            return None, None, (f"inputs.{side}: 예전 해시의 파일 목록과 지금 skip 규칙의 파일 목록이 달라 다시 판정하지 않는다"
                                f"(예전 {len(files)}개, 지금 {len(current)}개)")
    return tree, run_in, None


def check_trees(folder, receipt):
    """(원본 입력, 고친 판 입력, 까닭, 보호할 경로 목록)."""
    mode = (receipt.get("params") or {}).get("mode") or "pair"
    if mode == "impl":
        return None, None, "params.mode 가 impl 이라 두 트리 다시 판정 대상이 아니다", []
    orig, o_in, why = check_tree(folder, receipt, "orig")
    if why:
        return None, None, why, []
    fixed, f_in, why = check_tree(folder, receipt, "fixed")
    if why:
        return None, None, why, []
    return o_in, f_in, None, list(dict.fromkeys(x for x in (orig, fixed, o_in, f_in) if x))


def listed_paths(folder, receipt):
    """증적이 적어 둔 입력 경로 전부(해시 확인에 성공하든 아니든). 출력 폴더 보호에 쓴다."""
    out = []
    for side in ("orig", "fixed"):
        inp = (receipt.get("inputs") or {}).get(side)
        if isinstance(inp, dict):
            p = inp.get("path")
            if isinstance(p, str) and p:
                out.append(os.path.abspath(p))
            root = inp.get("root")
            if inp.get("kind") == "zip" and isinstance(root, str) and root:
                out.append(os.path.join(folder, *root.split("/")))
    return out


def _tool_version(receipt, name):
    for t in receipt.get("tools") or []:
        if isinstance(t, dict) and t.get("name") == name:
            return t.get("version")
    return None


def params_env(folder, receipt, profile):
    """증적에 적힌 설정을 유지하고 PROFILE 만 새 이름으로 바꾼 환경. 영수증이 가리키는 경로는 읽지도 돌리지도 않는다:
    허용 목록은 검증한 증적 안 사본(artifacts/allow-list.json)에서 되살리고, 사본 없이는 되살릴 수 없는 설정은 ValueError 로 거부한다."""
    env = {k: v for k, v in os.environ.items() if k not in _ENV_CLEAR}
    env["PROFILE"] = profile
    p = receipt.get("params") or {}
    # 도구 목록의 버전만 보면 java.residue_kind 가 custom 인 증적을 놓친다. 둘 다 본다
    if _tool_version(receipt, "residue") == "custom" or (receipt.get("java") or {}).get("residue_kind") == "custom":
        raise ValueError("RESIDUE 로 준 스크립트는 되살리지 않는다(증적이 가리키는 스크립트를 돌리지 않는다)")
    if p.get("tls_targets") or p.get("tls_targets_orig"):
        raise ValueError("TLS_TARGETS 는 다시 연결해야 해서 되살리지 않는다(증적이 가리키는 호스트에 접속하지 않는다)")
    if p.get("systems"):
        raise ValueError("SYSTEMS 파일은 되살리지 않는다(증적이 가리키는 파일을 읽지 않는다)")
    if p.get("classic"):
        env["CLASSIC"] = p["classic"]
    if "expect" in p:
        env["EXPECT"] = ",".join(p["expect"]) or "none"
    if p.get("scope"):
        env["SCOPE"] = p["scope"]
    if p.get("tls_via"):
        env["TLS_VIA"] = p["tls_via"]
    # 허용 목록: 증적 안 사본만 쓴다. 안 썼으면 none 으로 꺼서 <W>/notes 자동 찾기가 새로 켜지지 않게 한다
    al = receipt.get("allowlist") or {}
    if p.get("allow"):
        if al.get("file") != "artifacts/allow-list.json" or not al.get("file_sha256"):
            raise ValueError("허용 목록 사본이 증적에 없어 되살릴 수 없다")
        copy = os.path.join(folder, "artifacts", "allow-list.json")
        if os.path.islink(copy) or not os.path.isfile(copy):
            raise ValueError("허용 목록 사본을 읽을 수 없다")
        env["ALLOW"] = copy
    else:
        env["ALLOW"] = "none"
    if p.get("recon"):
        raise ValueError("RECON 파일은 증적에 사본이 없어 되살릴 수 없다")
    env["RECON"] = "none"
    ex = p.get("exclude") or []
    if any(re.search(r"[\s,]", x) or x.startswith("/") for x in ex):
        raise ValueError("EXCLUDE 글롭에 공백·쉼표·앞 슬래시가 있어 그대로 되살릴 수 없다")
    env["EXCLUDE"] = " ".join(ex) or "none"
    if "require_review" in p:
        env["REQUIRE_REVIEW"] = "1" if p["require_review"] else "0"
    if "fail_on_review" in p:
        env["FAIL_ON_REVIEW"] = "1" if p["fail_on_review"] else "0"
    if "require_resolved" in p:
        env["REQUIRE_RESOLVED"] = "1" if p["require_resolved"] else "0"
    if p.get("expect_from"):
        env["EXPECT_FROM"] = p["expect_from"]
    if p.get("review_max_age_days") is not None:
        env["REVIEW_MAX_AGE_DAYS"] = str(p["review_max_age_days"])
    if p.get("max_file_bytes"):
        env["MAX_FILE_MIB"] = str(max(1, int(p["max_file_bytes"]) >> 20))
    return env


def unique_out(base):
    path, n = base, 1
    while os.path.lexists(path):
        n += 1
        path = f"{base}-{n}"
    return path


def _safe(text):
    """한 줄로 찍을 글: 제어 문자는 \\n 같은 풀어 쓴 꼴로 바꾼다."""
    out = []
    for ch in str(text):
        code = ord(ch)
        if (ch in "\n\r\t" or code < 32 or code == 127 or 0x80 <= code <= 0x9f
                or 0x200b <= code <= 0x200f or 0x2028 <= code <= 0x202e or 0x2060 <= code <= 0x2069
                or code == 0xfeff):
            out.append(repr(ch)[1:-1])
        else:
            out.append(ch)
    return "".join(out)


def inside(path, parent):
    """path 가 parent 와 같거나 그 안이다(문자열 비교: 지운 폴더 안 캐시 항목을 버릴 때만 쓴다)."""
    a, b = os.path.realpath(path), os.path.realpath(parent)
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def dest_out(out, folders, index, evidence, orig, trees=()):
    """이 증적에 쓸 새 출력 폴더 경로(만들지는 않는다. 아직 없어야 한다)."""
    if out and len(folders) == 1:
        return os.path.abspath(out)
    if out:
        name = os.path.basename(os.path.abspath(evidence)) or f"rejudge-{index + 1}"
        return unique_out(os.path.join(os.path.abspath(out), name))
    return prove.default_out(orig, prefix="rejudge", trees=trees)


def _drop_cache(cache, paths):
    """지운 폴더 안을 가리키는 캐시 항목을 버린다."""
    if not cache:
        return
    for k in list(cache):
        v = cache[k]
        if isinstance(v, str) and any(inside(v, p) for p in paths):
            cache.pop(k, None)


def _exists_error(e):
    """prove.run 이 새 출력 폴더가 이미 있다는 이유로 거부했는가(다른 실행이 만든 폴더라 지우면 안 된다)."""
    return isinstance(e, prove.UsageError) and "출력 폴더가 이미 있다" in str(e)


def rejudge(folder, profile, out=None, quiet=False, cache=None):
    """한 증적 폴더를 새 프로필로 다시 판정한다. (성공 여부, 출력 한 줄, 새 폴더 또는 None). 어떤 오류든 그 폴더만 건너뛴다."""
    folder = os.path.abspath(folder)
    try:
        receipt = load_receipt(folder)
        return _rejudge(folder, receipt, profile, out, quiet, cache)
    except _EXC as e:
        return False, _safe(f"{folder}: 건너뜀: {e}"), None


def _rejudge(folder, receipt, profile, out, quiet, cache):
    cleanup = []  # 이번 실행이 만든 폴더만 실패 때 지운다
    success = False
    try:
        try:
            orig, fixed, why, keep = check_trees(folder, receipt)
            if why:
                return False, _safe(f"{folder}: 건너뜀: {why}"), None
            if out is None:
                raise ValueError("출력 폴더가 없다")
            out = os.path.abspath(out)
            for guard in [folder] + keep:
                if prove.within(out, guard):
                    return False, _safe(f"{folder}: 건너뜀: 출력 폴더가 예전 증적이나 입력 트리 안이다: {out}"), None
            if os.path.lexists(out):
                raise ValueError(f"출력 폴더가 이미 있다(덮어쓰지 않음): {out}")
            p = receipt.get("params") or {}
            mode = p.get("mode") or "pair"
            old_profile = p.get("profile") or rules.DEFAULT_PROFILE
            old_verdict = receipt.get("verdict") or "?"
            params = prove.Params(params_env(folder, receipt, profile), mode="check" if mode == "check" else "pair")
            os.makedirs(os.path.dirname(out), exist_ok=True)
            if os.path.lexists(out):
                raise ValueError(f"출력 폴더가 이미 있다(덮어쓰지 않음): {out}")
            try:
                new_r, code, _ = prove.run(orig, fixed, params, out, cache, quiet=quiet)
            except BaseException as e:
                # prove.run 이 "이미 있다"로 거부했으면 다른 실행이 만든 폴더다. 그 밖의 실패면 이번 실행이 만든 폴더만 지운다
                if not _exists_error(e) and os.path.isdir(out) and not os.path.islink(out):
                    cleanup.append(out)
                raise
            cleanup.append(out)  # 이번 실행이 만든 출력 폴더(아래 확인에 실패하거나 중단되면 지운다)
            if code == 3:
                # prove.run 종료 3: 새 증적이 스스로를 다시 확인하지 못했거나 판정이 미판정이다. 어느 검사인지 적는다
                undecided = [str(c.get("id") or c.get("title") or "?") for c in new_r.get("checks") or []
                             if isinstance(c, dict) and c.get("status") == "undecided"]
                detail = f"; 미판정 검사: {', '.join(undecided)}" if undecided else ""
                raise ValueError(f"새 증적 검증이 실패했거나 판정이 미판정이다(prove.run 종료 3{detail})")
            # prove.run 은 지금 scan/skip-dirs 로 걷는다. 확인 때 쓴 규칙과 달라졌거나 확인 뒤 트리가 바뀌면 해시가 달라진다
            for side in ("orig", "fixed"):
                old_in = (receipt.get("inputs") or {}).get(side) or {}
                new_in = (new_r.get("inputs") or {}).get(side) or {}
                want, got = old_in.get("tree_sha256"), new_in.get("tree_sha256")
                if want and got != want:
                    raise ValueError(f"입력 트리가 확인 뒤에 바뀌었다(지금 {got}, 증적은 {want})")
                want_zip, got_zip = old_in.get("zip_sha256"), new_in.get("zip_sha256")
                if want_zip and got_zip != want_zip:
                    raise ValueError(f"zip 파일이 확인 뒤에 바뀌었다(지금 {got_zip}, 증적은 {want_zip})")
            # prove.run 이 해시한 뒤 스캔하는 동안 바뀐 트리와 zip 도 막는다
            _o2, _f2, why2, _k2 = check_trees(folder, receipt)
            if why2:
                raise ValueError(f"입력 트리가 판정 중에 바뀌었다: {why2}")
            old_rs = receipt.get("ruleset_version")
            new_rs = new_r.get("ruleset_version")
            new_verdict = new_r["verdict"]
            note = rc.pending_note(new_r, en=True)
            if note:
                new_verdict += f" ({note})"
            line = f"{folder}: {old_profile} {old_verdict} → {params.profile} {new_verdict}"
            if old_rs != new_rs:
                line += f" [ruleset {old_rs if old_rs is not None else '?'} → {new_rs}]"
            line += f"  {out}"
            success = True
            return True, _safe(line), out
        except _EXC as e:
            return False, _safe(f"{folder}: 건너뜀: {e}"), None
    finally:
        if not success:
            for path in cleanup:
                if path and os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path, ignore_errors=True)
            _drop_cache(cache, cleanup)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("evidence", nargs="+", help="past evidence folder (contains receipt.json)")
    ap.add_argument("--profile", required=True, help="algorithm profile to judge under (scan/profiles.json)")
    ap.add_argument("--out", help="new evidence folder, or a parent folder when several inputs are given")
    a = ap.parse_args(argv)
    profile = a.profile.strip().lower()
    if profile not in rules.PROFILES:
        ap.error(f"PROFILE은 {', '.join(rules.PROFILES)} 중 하나: {a.profile!r}")
    if a.out:
        out = os.path.abspath(a.out)
        for raw_ev in a.evidence:
            ev = os.path.abspath(raw_ev)
            guards = [ev]
            try:
                receipt = load_receipt(ev)
                # 트리 확인에 실패한 폴더도 영수증에 적힌 입력 경로는 지킨다
                guards += listed_paths(ev, receipt)
                _o, _f, why, keep = check_trees(ev, receipt)
                if not why:
                    guards += keep
            except Exception:  # noqa: BLE001, S110  읽을 수 없는 폴더는 아래 반복에서 건너뛴다
                pass
            blocked = False
            for g in guards:
                if not g:
                    continue
                try:
                    hit = prove.within(out, g)
                except (OSError, ValueError):
                    continue  # 경로 하나(잘못된 --out 이나 NUL 이 든 영수증 경로)가 다른 보호 경로 확인을 막지 않는다
                if hit:
                    blocked = True
                    break
            if blocked:
                print(_safe(f"{ev}: 출력 폴더가 증적 폴더나 그 입력 트리 안이다. 아무것도 쓰지 않고 멈춘다: {out}"))
                return 2
    failed = 0
    for i, raw_folder in enumerate(a.evidence):
        # 출력 폴더 이름을 정하려면 먼저 입력을 확인한다. 실패한 폴더는 빈 출력 폴더를 남기지 않는다.
        folder = os.path.abspath(raw_folder)
        why = None
        try:
            receipt = load_receipt(folder)
            orig, _fixed, why, keep = check_trees(folder, receipt)
            if not why:
                # 기본 출력 폴더는 이 배치의 모든 증적 폴더와 입력 트리 바깥에 둔다(시작 위치가 다른 증적 안이어도)
                all_ev = [os.path.abspath(x) for x in a.evidence]
                dest = dest_out(a.out, a.evidence, i, folder, orig, trees=list(keep) + all_ev)
        except Exception as e:  # noqa: BLE001  한 폴더가 이상해도 나머지는 계속 판정한다
            why = str(e) or type(e).__name__
        if why:
            print(_safe(f"{folder}: 건너뜀: {why}"))
            failed += 1
            continue
        cache = {}  # 증적마다 새 캐시: 앞 증적의 CBOM 산출물을 다음 증적이 베끼지 않게 한다
        try:
            # 증적마다 한 줄만 찍는다(전체 보고서가 아니다)
            ok, line, _ = rejudge(folder, profile, dest, quiet=True, cache=cache)
        except Exception as e:  # noqa: BLE001
            ok, line = False, f"{folder}: 건너뜀: {str(e) or type(e).__name__}"
        print(_safe(line))
        if not ok:
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
