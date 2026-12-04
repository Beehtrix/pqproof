# rejudge.py: 지난 증적 폴더의 트리를 다른 알고리즘 프로필로 다시 판정한다(표준 라이브러리만).
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2 --out <폴더>
# receipt.json 의 입력 경로와 트리 해시를 읽고, 그때 쓴 건너뛰기 규칙으로 해시를 다시 계산한다. 경로가 없거나 해시가
# 다르면 그 폴더는 건너뛴다(바뀐 트리는 판정하지 않는다). zip 입력은 증적 안 in/ 에 풀어 둔 사본을 쓴다.
# 예전 증적 폴더와 규칙 파일은 건드리지 않는다. 판정이 달라지면 프로필 때문이다.
"""Re-run the trees from a past evidence folder under another algorithm profile."""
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
              "EXPECT_FROM", "REVIEW_MAX_AGE_DAYS", "MAX_FILE_MIB", "EV_NAME", "EXTRA_EV")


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
        if not root.startswith("in/") or not os.path.isdir(tree) or os.path.islink(tree):
            return None, None, f"inputs.{side}: zip 입력을 푼 트리 {root} 가 없다"
        want = inp.get("zip_sha256")
        if not path or not want or not os.path.isfile(path) or os.path.islink(path) or prove.sha256_file(path) != want:
            return None, None, (f"inputs.{side}: 원래 zip 이 없거나 바뀌었다({path or '(비움)'}). 풀어 둔 사본만으로는 zip 안 링크를 "
                                "되살릴 수 없어 다시 판정하지 않는다")
        return tree, path, None
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return None, None, f"inputs.{side}: 입력 경로가 없다: {path or '(비움)'}"
    return path, path, None


def copy_checked(tree, files, dest):
    """해시를 잰 파일 목록(상대 경로)만 dest 로 복사한다. 링크는 링크로 둔다."""
    for rel, _digest, _size in files:
        src, dst = os.path.join(tree, *rel.split("/")), os.path.join(dest, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.islink(src):
            os.symlink(os.readlink(src), dst)
        else:
            shutil.copyfile(src, dst)
    os.makedirs(dest, exist_ok=True)


def check_tree(folder, receipt, side, keepdir=None):
    """트리가 증적에 적힌 해시와 같으면 (해시를 잰 트리, prove.run 입력), 아니면 (None, None, 까닭). 바뀐 트리는 판정하지 않는다.
    형식 1·2 증적은 해시가 하위 target 같은 폴더를 건너뛰지만 prove.run 은 건너뛰지 않는다. keepdir 를 주면 해시를 잰 파일만
    keepdir/<side> 로 복사해 다시 재고, 그 사본을 prove.run 입력으로 쓴다(해시가 덮지 않은 파일이 판정에 들어가지 않게).
    사본은 새 증적 옆(<out>.in)에 남아 새 영수증이 가리키는 경로가 이어진다. 해시를 잰 트리는 원래 경로 그대로 돌려준다."""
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
    if keepdir and skip == rc.LEGACY and run_in == tree:
        copy = os.path.join(keepdir, side)
        copy_checked(tree, files, copy)
        if rc.tree_sha256(rc.tree_files(copy, skip)) != want:
            return None, None, f"inputs.{side}: 복사한 사본의 트리 해시가 다르다"
        run_in = copy
    return tree, run_in, None


def check_trees(folder, receipt, keepdir=None):
    """(원본 입력, 고친 판 입력, 까닭, 보호할 경로 목록)."""
    mode = (receipt.get("params") or {}).get("mode") or "pair"
    if mode == "impl":
        return None, None, "params.mode 가 impl 이라 두 트리 다시 판정 대상이 아니다", []
    orig, o_in, why = check_tree(folder, receipt, "orig", keepdir)
    if why:
        return None, None, why, []
    fixed, f_in, why = check_tree(folder, receipt, "fixed", keepdir)
    if why:
        return None, None, why, []
    return o_in, f_in, None, [orig, fixed, o_in, f_in]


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
    if _tool_version(receipt, "residue") == "custom":
        raise ValueError("RESIDUE 로 준 스크립트는 되살리지 않는다(증적이 가리키는 스크립트를 돌리지 않는다)")
    if p.get("tls_targets") or p.get("tls_targets_orig"):
        raise ValueError("TLS_TARGETS 는 다시 연결해야 해서 되살리지 않는다(증적이 가리키는 호스트에 접속하지 않는다)")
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


def inside(path, parent):
    """path 가 parent 와 같거나 그 안이다(심볼릭 링크를 푼 실제 경로로 본다)."""
    a, b = os.path.realpath(path), os.path.realpath(parent)
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep)


def dest_out(out, folders, index, evidence, orig):
    """이 증적에 쓸 새 출력 폴더 경로(만들지는 않는다. 아직 없어야 한다)."""
    if out and len(folders) == 1:
        return os.path.abspath(out)
    if out:
        name = os.path.basename(os.path.abspath(evidence)) or f"rejudge-{index + 1}"
        return unique_out(os.path.join(os.path.abspath(out), name))
    return prove.default_out(orig, prefix="rejudge")


def rejudge(folder, profile, out=None, quiet=False, cache=None):
    """한 증적 폴더를 새 프로필로 다시 판정한다. (성공 여부, 출력 한 줄, 새 폴더 또는 None). 어떤 오류든 그 폴더만 건너뛴다."""
    folder = os.path.abspath(folder)
    try:
        receipt = load_receipt(folder)
        return _rejudge(folder, receipt, profile, out, quiet, cache)
    except (prove.UsageError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        return False, f"{folder}: 건너뜀: {e}", None


def _rejudge(folder, receipt, profile, out, quiet, cache):
    keepdir = None
    made = None  # 이번 실행이 만든 출력 폴더만 실패 때 지운다
    try:
        orig, fixed, why, keep = check_trees(folder, receipt)
        if why:
            return False, f"{folder}: 건너뜀: {why}", None
        if out is None:
            raise ValueError("출력 폴더가 없다")
        out = os.path.abspath(out)
        for guard in [folder] + keep:
            if inside(out, guard) or inside(out + ".in", guard):
                return False, f"{folder}: 건너뜀: 출력 폴더가 예전 증적이나 입력 트리 안이다: {out}", None
        if os.path.lexists(out + ".in"):
            raise ValueError(f"사본 폴더가 이미 있다(덮어쓰지 않음): {out}.in")
        keepdir = out + ".in"
        orig, fixed, why, _ = check_trees(folder, receipt, keepdir)
        if why:
            shutil.rmtree(keepdir, ignore_errors=True)
            return False, f"{folder}: 건너뜀: {why}", None
        p = receipt.get("params") or {}
        mode = p.get("mode") or "pair"
        old_profile = p.get("profile") or rules.DEFAULT_PROFILE
        old_verdict = receipt.get("verdict") or "?"
        params = prove.Params(params_env(folder, receipt, profile), mode="check" if mode == "check" else "pair")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        if not os.path.lexists(out):
            made = out
        new_r, _, _ = prove.run(orig, fixed, params, out, cache, quiet=quiet)
    except (prove.UsageError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        if keepdir:
            shutil.rmtree(keepdir, ignore_errors=True)
        if made and os.path.isdir(made) and not os.path.islink(made):
            shutil.rmtree(made, ignore_errors=True)
        return False, f"{folder}: 건너뜀: {e}", None
    return True, f"{folder}: {old_profile} {old_verdict} → {params.profile} {new_r['verdict']}  {out}", out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("evidence", nargs="+", help="past evidence folder (contains receipt.json)")
    ap.add_argument("--profile", required=True, help="algorithm profile to judge under (scan/profiles.json)")
    ap.add_argument("--out", help="new evidence folder, or a parent folder when several inputs are given")
    a = ap.parse_args(argv)
    profile = a.profile.strip().lower()
    if profile not in rules.PROFILES:
        sys.exit(f"PROFILE은 {', '.join(rules.PROFILES)} 중 하나: {a.profile!r}")
    if a.out:
        out = os.path.abspath(a.out)
        for ev in a.evidence:
            ev = os.path.abspath(ev)
            guards = [ev]
            try:
                _o, _f, why, keep = check_trees(ev, load_receipt(ev))
                guards += keep if not why else []
            except Exception:  # noqa: BLE001  읽을 수 없는 폴더는 아래 반복에서 건너뛴다
                pass
            if any(inside(out, g) for g in guards):
                print(f"{ev}: 출력 폴더가 증적 폴더나 그 입력 트리 안이다. 아무것도 쓰지 않고 멈춘다: {out}")
                return 2
    failed = 0
    cache = {}
    for i, folder in enumerate(a.evidence):
        # 출력 폴더 이름을 정하려면 먼저 입력을 확인한다. 실패한 폴더는 빈 출력 폴더를 남기지 않는다.
        folder = os.path.abspath(folder)
        try:
            receipt = load_receipt(folder)
            orig, _fixed, why, _keep = check_trees(folder, receipt)
            if not why:
                dest = dest_out(a.out, a.evidence, i, folder, orig)
        except Exception as e:  # noqa: BLE001  한 폴더가 이상해도 나머지는 계속 판정한다
            why = str(e) or type(e).__name__
        if why:
            print(f"{folder}: 건너뜀: {why}")
            failed += 1
            continue
        try:
            ok, line, _ = rejudge(folder, profile, dest, cache=cache)
        except Exception as e:  # noqa: BLE001
            ok, line = False, f"{folder}: 건너뜀: {str(e) or type(e).__name__}"
        print(line)
        if not ok:
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
