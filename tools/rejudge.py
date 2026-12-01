# rejudge.py: 지난 증적 폴더의 트리를 다른 알고리즘 프로필로 다시 판정한다(표준 라이브러리만).
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2
#   python3 -I tools/rejudge.py <증적 폴더> ... --profile cnsa2 --out <폴더>
# receipt.json 의 입력 경로와 트리 해시를 읽고, 그때 쓴 건너뛰기 규칙으로 해시를 다시 계산한다. 경로가 없거나 해시가
# 다르면 그 폴더는 건너뛴다(바뀐 트리는 판정하지 않는다). zip 입력은 증적 안 in/ 에 풀어 둔 사본을 쓴다.
# 예전 증적 폴더와 규칙 파일은 건드리지 않는다. 판정이 달라지면 프로필 때문이다.
"""Re-run the trees from a past evidence folder under another algorithm profile."""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import prove  # noqa: E402
from pqlite import receipt as rc  # noqa: E402
from pqlite import rules  # noqa: E402

# Params 를 증적에 적힌 값으로 다시 만들 때 덮어쓰는 환경 변수(프로필은 새 이름으로 따로 넣는다).
_ENV_CLEAR = ("OUT", "PROFILE", "EXPECT", "CLASSIC", "SCOPE", "TLS_VIA", "TLS_TARGETS", "TLS_TARGETS_ORIG",
              "RESIDUE", "ALLOW", "EXCLUDE", "RECON", "REQUIRE_REVIEW", "FAIL_ON_REVIEW", "REQUIRE_RESOLVED",
              "EXPECT_FROM", "REVIEW_MAX_AGE_DAYS", "MAX_FILE_MIB", "EV_NAME")


def load_receipt(folder):
    path = os.path.join(folder, "receipt.json")
    if not os.path.isfile(path):
        raise ValueError(f"receipt.json 이 없다: {folder}")
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def tree_path(folder, inp, side):
    """다시 해시하고 prove.run 에 넘길 트리 경로. 없거나 형식이 아니면 (None, 까닭)."""
    if inp.get("kind") == "zip":
        root = inp.get("root") or ""
        tree = os.path.join(folder, *root.split("/")) if root else ""
        if not root.startswith("in/") or not os.path.isdir(tree) or os.path.islink(tree):
            return None, f"inputs.{side}: zip 입력을 푼 트리 {root} 가 없다"
        return tree, None
    path = inp.get("path") or ""
    if not path or not os.path.isdir(path) or os.path.islink(path):
        return None, f"inputs.{side}: 입력 경로가 없다: {path or '(비움)'}"
    return path, None


def check_tree(folder, receipt, side):
    """트리가 증적에 적힌 해시와 같으면 경로, 아니면 (None, 까닭). 바뀐 트리는 판정하지 않는다."""
    inputs = receipt.get("inputs") or {}
    if side not in inputs or not isinstance(inputs[side], dict):
        return None, f"inputs.{side} 칸이 없다"
    inp = inputs[side]
    tree, why = tree_path(folder, inp, side)
    if why:
        return None, why
    try:
        skip = rc._tree_rules(folder, receipt)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return None, f"inputs.{side}: skip-dirs 사본을 읽을 수 없다 ({e})"
    got = rc.tree_sha256(rc.tree_files(tree, skip))
    want = inp.get("tree_sha256")
    if got != want:
        return None, f"inputs.{side}: 트리 해시가 다르다(지금 {got}, 증적은 {want})"
    return tree, None


def check_trees(folder, receipt):
    mode = (receipt.get("params") or {}).get("mode") or "pair"
    if mode == "impl":
        return None, None, "params.mode 가 impl 이라 두 트리 다시 판정 대상이 아니다"
    orig, why = check_tree(folder, receipt, "orig")
    if why:
        return None, None, why
    fixed, why = check_tree(folder, receipt, "fixed")
    if why:
        return None, None, why
    return orig, fixed, None


def params_env(receipt, profile):
    """증적에 적힌 설정을 유지하고 PROFILE 만 새 이름으로 바꾼 환경."""
    env = {k: v for k, v in os.environ.items() if k not in _ENV_CLEAR}
    env["PROFILE"] = profile
    p = receipt.get("params") or {}
    if p.get("classic"):
        env["CLASSIC"] = p["classic"]
    if "expect" in p:
        env["EXPECT"] = ",".join(p["expect"]) or "none"
    if p.get("scope"):
        env["SCOPE"] = p["scope"]
    if p.get("tls_via"):
        env["TLS_VIA"] = p["tls_via"]
    if p.get("tls_targets"):
        env["TLS_TARGETS"] = " ".join(p["tls_targets"])
    if p.get("tls_targets_orig"):
        env["TLS_TARGETS_ORIG"] = " ".join(p["tls_targets_orig"])
    if p.get("residue") and os.path.isfile(p["residue"]):
        env["RESIDUE"] = p["residue"]
    if p.get("allow") and os.path.isfile(p["allow"]):
        env["ALLOW"] = p["allow"]
    if p.get("recon") and os.path.isfile(p["recon"]):
        env["RECON"] = p["recon"]
    if p.get("exclude"):
        env["EXCLUDE"] = " ".join(p["exclude"])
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


def dest_out(out, folders, index, evidence, orig):
    """이 증적에 쓸 새 출력 폴더(아직 없어야 한다)."""
    if out and len(folders) == 1:
        return os.path.abspath(out)
    if out:
        os.makedirs(out, exist_ok=True)
        name = os.path.basename(os.path.abspath(evidence)) or f"rejudge-{index + 1}"
        return unique_out(os.path.join(os.path.abspath(out), name))
    return prove.default_out(orig, prefix="rejudge")


def rejudge(folder, profile, out=None, quiet=False, cache=None):
    """한 증적 폴더를 새 프로필로 다시 판정한다. (성공 여부, 출력 한 줄, 새 폴더 또는 None)."""
    folder = os.path.abspath(folder)
    try:
        receipt = load_receipt(folder)
    except (OSError, ValueError, json.JSONDecodeError) as e:
        return False, f"{folder}: 건너뜀: {e}", None
    orig, fixed, why = check_trees(folder, receipt)
    if why:
        return False, f"{folder}: 건너뜀: {why}", None
    p = receipt.get("params") or {}
    mode = p.get("mode") or "pair"
    old_profile = p.get("profile") or rules.DEFAULT_PROFILE
    old_verdict = receipt.get("verdict") or "?"
    try:
        params = prove.Params(params_env(receipt, profile), mode="check" if mode == "check" else "pair")
        new_r, _, _ = prove.run(orig, fixed, params, out, cache, quiet=quiet)
    except prove.UsageError as e:
        return False, f"{folder}: 건너뜀: {e}", None
    line = f"{folder}: {old_profile} {old_verdict} → {params.profile} {new_r['verdict']}  {out}"
    return True, line, out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("evidence", nargs="+", help="past evidence folder (contains receipt.json)")
    ap.add_argument("--profile", required=True, help="algorithm profile to judge under (scan/profiles.json)")
    ap.add_argument("--out", help="new evidence folder, or a parent folder when several inputs are given")
    a = ap.parse_args(argv)
    profile = a.profile.strip().lower()
    if profile not in rules.PROFILES:
        sys.exit(f"PROFILE은 {', '.join(rules.PROFILES)} 중 하나: {a.profile!r}")
    failed = 0
    cache = {}
    for i, folder in enumerate(a.evidence):
        # 출력 폴더 이름을 정하려면 먼저 입력을 확인한다. 실패한 폴더는 빈 출력 폴더를 남기지 않는다.
        try:
            receipt = load_receipt(os.path.abspath(folder))
            orig, _fixed, why = check_trees(os.path.abspath(folder), receipt)
        except (OSError, ValueError, json.JSONDecodeError) as e:
            orig, why = None, str(e)
        if why:
            print(f"{os.path.abspath(folder)}: 건너뜀: {why}")
            failed += 1
            continue
        dest = dest_out(a.out, a.evidence, i, folder, orig)
        ok, line, _ = rejudge(folder, profile, dest, cache=cache)
        print(line)
        if not ok:
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
