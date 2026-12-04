# cli.py: 콘솔 명령 pqproof. `bash prove.sh` 와 같은 동작을 하고, 하위 명령 sarif·doctor·build-probe·mutations 를 더한다.
#   pqproof <원본 폴더|zip> <고친 폴더|zip>     환경 변수(OUT, ALLOW, REQUIRE_REVIEW, TLS_TARGETS ...)는 prove.sh 와 같다
#   pqproof --verify <결과 폴더> · pqproof --unit [이름] · pqproof --selftest
#   pqproof sarif <결과 폴더> [-o 파일] [--uri-prefix P] [--anchor 파일]
#   pqproof doctor          바깥 도구 점검표(bash, openssl, keytool, tls_probe, go)와 번들 예제 폴더
#   pqproof examples        번들 예제 폴더 경로 한 줄(0.7.0, ex=$(pqproof examples) 로 쓴다)
#   pqproof build-probe     tls_probe 를 사용자 캐시 폴더에 빌드(Go 1.27+, 인터넷 없음)
#   pqproof mutations [--strict]   심어 둔 결함 시험 묶음
#   pqproof impl prompt|judge ...  구현 검증(KpqC KAT 대조). 파이썬만 쓴다(bash 없이, Windows 에서도). 구현은 실행하지 않는다.
#                                  judge --pq-verify "<인자>" 는 사용자가 따로 설치한 pq-verify 로 NIST PQC 구현 감사도 한다(i-nist)
# 도구 본체는 패키지 데이터 pqproof/_tool(설치본) 또는 저장소 루트(소스에서 실행)에서 찾는다. PQPROOF_HOME 으로 바꿀 수 있다.
# prove.sh 는 이 파이썬(sys.executable)으로 돌게 PYTHON 을 넘긴다. 판정 출력의 다시 확인 안내가 pqproof 로 나오게 PQPROOF_ENTRY 도 넘긴다.
# 재검증(--verify)·--version·sarif·--env 는 bash 없이 이 파이썬으로만 돈다(Windows 에서도). 스캔·시험은 bash·grep·awk·OpenSSL 이
# 있어야 해서 Windows 에서는 WSL 안내 뒤 2로 끝낸다.
"""Console entry point: `pqproof` behaves like `bash prove.sh`, plus sarif, doctor, build-probe and mutations."""
import os
import re
import subprocess
import sys

from pqproof import __version__
from pqproof import deps

USAGE = """usage:
  pqproof <original dir|zip> <converted dir|zip>   judge both trees, write the evidence folder (env vars as in prove.sh)
  pqproof check <dir|zip>                          judge one tree as it is now (no original: after the migration, in CI)
  pqproof inventory <dir|zip>                      no verdict: CBOM rows, classical lines per family, PQC name lines
  pqproof impl prompt [--param P ...] [-o file]    KpqC implementation check: write the question sheet your harness answers
  pqproof impl judge [<answers.json|kat.rsp>] [--param P] [--pq-verify "ARGS"]
                                                   compare the answers with pinned reference KAT versions, write the evidence
                                                   folder (PQ-Proof does not run your code; a KAT match, not a certification).
                                                   --pq-verify "--audit-kem LIB ML-KEM-768" also runs pq-verify (installed apart,
                                                   PQ_VERIFY or PATH) on a NIST PQC library: pq-verify runs that library
  pqproof --verify <out dir>                       re-check an evidence folder (schema, receipt_id, file hashes, HTML)
  pqproof --unit [name]                            unit tests (standard library unittest)
  pqproof --selftest                               offline self-test on the bundled examples
  pqproof sarif <out dir> [-o file] [--uri-prefix path/] [--anchor file] [--lang en|ko] [--include-notes]
  pqproof doctor                                   list the external programs PQ-Proof uses and what is missing
  pqproof examples                                 print the folder of the bundled example trees (classic, pqc, ...)
  pqproof build-probe                              build tls_probe into the user cache (Go 1.27+, offline)
  pqproof mutations [--strict] [--only ids]        planted-defect suite
  pqproof --version | --help | --env               (--env prints the environment variables prove.sh reads)
--lang en|ko with the judging commands (two trees, check, inventory, impl) picks the language of the screen output: Korean by
default, English with --lang en or PQPROOF_LANG=en (--lang wins). The result folder is byte-identical in both languages.
--lang only changes the screen of the judging commands (--verify and --version do not read it); sarif has its own --lang (default en).
exit codes: 0 pass, 1 fail, 2 usage or input error, 3 undecided, 4 tool error, 5 pass with checks that need review
(only with FAIL_ON_REVIEW=1). A skipped check is never counted as passed.
--verify, sarif, impl, --env and --version need only Python; judging trees needs bash, grep, awk and OpenSSL (on Windows, use WSL)."""

WINDOWS = ("pqproof: judging two trees runs bash, grep, awk and OpenSSL, so on Windows run it inside WSL: `wsl --install`, then "
           "`pip install pqproof` in the Ubuntu shell. Re-checking evidence works here without WSL: pqproof --verify <folder>, "
           "pqproof sarif <folder>.")


def is_windows():
    return os.name == "nt"


def env_settings(root):
    """guide/configuration.md 의 설정 표(| `이름` | 기본값 | 뜻 |)를 영어 줄로(0.7.0). 표가 없으면 빈 목록."""
    path = os.path.join(root, "guide", "configuration.md")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        text = f.read()

    def plain(cell):
        return re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", cell).replace("`", "").strip()
    return [(name, plain(default), plain(meaning)) for name, default, meaning
            in re.findall(r"^\| `([A-Z][A-Z0-9_]*)` \| (.*?) \| (.*?) \|$", text, re.M)]


def env_help(root):
    """설정 변수 영어 목록(guide/configuration.md)과 prove.sh 머리 주석(한국어, 둘째 줄부터 첫 비주석 줄 앞까지). bash 없이 읽는다."""
    rows = env_settings(root)
    head = []
    if rows:
        head = ["PQ-Proof settings (environment variables; details: guide/configuration.md)"]
        head += [f"  {n}={d if d not in ('none', '') else ''}  # {m}" for n, d, m in rows]
        head += ["", "Notes from prove.sh (Korean):"]
    lines = []
    with open(os.path.join(root, "prove.sh"), encoding="utf-8") as f:
        for i, line in enumerate(f):
            if i == 0:
                continue
            if not line.startswith("#"):
                break
            lines.append(line.rstrip("\n"))
    return "\n".join(head + lines)


def version_line():
    """'pqproof 0.1.0 (ruleset 1, evidence format 2)'. 규칙 묶음·증적 형식은 도구 파일의 pqlite/version.py 가 안다."""
    root = tool_root()
    path = os.path.join(root, "pqlite", "version.py") if root else None
    if path and os.path.isfile(path):
        import importlib.util
        spec = importlib.util.spec_from_file_location("pqproof_tool_version", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        current, _ = mod.ruleset_history()
        return f"pqproof {__version__} (ruleset {current or 'unknown'}, evidence format {mod.FORMAT_VERSION})"
    return f"pqproof {__version__}"


def tool_root():
    """prove.sh 가 있는 폴더: PQPROOF_HOME → 패키지 데이터 → 저장소 루트."""
    here = os.path.dirname(os.path.abspath(__file__))
    for c in (os.environ.get("PQPROOF_HOME"), os.path.join(here, "_tool"), os.path.dirname(os.path.dirname(here))):
        if c and os.path.isfile(os.path.join(c, "prove.sh")):
            return c
    return None


def cache_bin():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "pqproof", "bin")


def probe_dir(root):
    """PROBE_BIN_DIR → <root>/bin(소스 실행) → 사용자 캐시. 바이너리가 있는 첫 곳, 없으면 캐시."""
    if os.environ.get("PROBE_BIN_DIR"):
        return os.environ["PROBE_BIN_DIR"]
    for c in (os.path.join(root, "bin"), cache_bin()):
        if deps.probe_binary(c):
            return c
    return cache_bin()


def child_env(root, entry=False):
    """prove.sh 에 넘길 환경. entry 면 PQPROOF_ENTRY=pqproof(판정 출력의 다시 확인 안내가 pqproof 로 나오게, 판정 실행에만)."""
    env = dict(os.environ)
    env.setdefault("PYTHON", sys.executable)
    env["PROBE_BIN_DIR"] = probe_dir(root)
    if entry:
        env["PQPROOF_ENTRY"] = "pqproof"
    else:
        env.pop("PQPROOF_ENTRY", None)
    return env


def run(cmd, env):
    try:
        return subprocess.call(cmd, env=env)
    except KeyboardInterrupt:
        return 130
    except OSError as e:
        print(f"pqproof: cannot start {cmd[0]}: {e}", file=sys.stderr)
        return 2


def preflight(root, inputs=(), quiet=False):
    rep = deps.check(inputs=inputs, bin_dir=probe_dir(root))
    for w in rep.warnings:
        if not quiet:
            print(f"pqproof: warning: {w}", file=sys.stderr)
    for e in rep.errors:
        print(f"pqproof: {e}", file=sys.stderr)
    return rep.ok()


def doctor(root):
    rep = deps.check(bin_dir=probe_dir(root), need_tls=False, need_pqverify=False)
    print(f"PQ-Proof {__version__}")
    print(f"tool: {root}")
    print(f"python: {sys.executable} ({sys.version.split()[0]})")
    for line in rep.info:
        print(f"  ok    {line}")
    for line in rep.optional:
        print(f"  info  {line}")
    for line in rep.warnings:
        print(f"  warn  {line}")
    for line in rep.errors:
        print(f"  MISSING {line}")
    ok, line = deps.go_ok()
    print(f"  {'ok   ' if ok else 'info '} go: {line} {'(can build tls_probe)' if ok else '(only needed for pqproof build-probe)'}")
    ok, line = kat_status(root)
    print(f"  {'ok   ' if ok else 'warn '} impl: {line}")
    ex = os.path.join(root, "examples")
    if os.path.isdir(ex):
        print(f"examples: {ex}")
        print(f'  try: pqproof "{os.path.join(ex, "classic")}" "{os.path.join(ex, "pqc")}"   # bundled before and after trees, a pass')
    return 0 if rep.ok() else 2


def kat_status(root):
    """doctor 의 구현 검증 줄: KpqC KAT 목록(scan/kat-kpqc.json·scan/kat/)을 도구 파일의 pqlite/impl.py 로 읽어 본다."""
    path = os.path.join(root, "pqlite", "impl.py")
    if not os.path.isfile(path):
        return False, "pqlite/impl.py is missing from this install"
    import importlib.util
    spec = importlib.util.spec_from_file_location("pqproof_tool_impl", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    try:
        m = mod.load_manifest()
    except mod.ManifestError as e:
        return False, f"the KpqC KAT list does not load: {e}"
    versions = [v for p in m["params"].values() for v in p["versions"]]
    return True, (f"KpqC KAT list with {len(m['params'])} parameter sets and {len(versions)} versions "
                  f"({sum(1 for v in versions if v['excerpt'])} with excerpts), Python only (pqproof impl prompt|judge)")


def build_probe(root):
    ok, line = deps.go_ok()
    if not ok:
        print(f"pqproof: build-probe needs Go 1.27 or later (crypto/mldsa). Found: {line}", file=sys.stderr)
        print("  Or download tls_probe-<os>-<arch> and SHA256SUMS from the GitHub release, run `shasum -a 256 -c --ignore-missing SHA256SUMS` in that folder, "
              "and set PROBE_BIN_DIR to that folder.", file=sys.stderr)
        return 2
    env = dict(os.environ)
    env["PROBE_BIN_DIR"] = os.environ.get("PROBE_BIN_DIR") or cache_bin()
    os.makedirs(env["PROBE_BIN_DIR"], exist_ok=True)
    return run(["bash", os.path.join(root, "build-probe.sh")], env)


def split_lang(argv):
    """'--lang X'·'--lang=X' 를 떼어 (넘길 인자, 나머지). 값 검사는 prove.py·sarif.py 가 한다. 값이 빠지면 ValueError(뒤 인자를 값으로
    먹어 엉뚱한 사용법 오류가 나지 않게)."""
    opt, rest, i = [], [], 0
    while i < len(argv):
        if argv[i] == "--lang":
            if i + 1 >= len(argv):
                raise ValueError("--lang 뒤에 en 또는 ko 를 준다 (--lang needs en or ko)")
            opt, i = argv[i:i + 2], i + 2
            continue
        if argv[i].startswith("--lang="):
            opt = [argv[i]]
        else:
            rest.append(argv[i])
        i += 1
    return opt, rest


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    lang = []
    if argv[:1] != ["sarif"]:  # sarif 의 --lang 은 SARIF 글의 언어라 그대로 둔다
        try:
            lang, argv = split_lang(argv)
        except ValueError as e:
            print(f"pqproof: {e}", file=sys.stderr)
            return 2
    first = argv[0] if argv else ""
    if first in ("-h", "--help", ""):
        print(USAGE)
        return 0 if first else 2
    if first in ("-V", "--version"):
        print(version_line())
        return 0
    if first == "sarif":
        from pqproof import sarif
        return sarif.main(argv[1:] + lang)
    root = tool_root()
    if not root:
        print("pqproof: the tool files (prove.sh, prove.py, pqlite/, scan/) are missing from this install. "
              "Reinstall the package or set PQPROOF_HOME to a PQ-Proof checkout.", file=sys.stderr)
        return 2
    if first == "examples":  # 번들 예제 폴더(python3 -c 'import pqproof ...' 줄은 venv 를 켜지 않으면 다른 파이썬을 불렀다)
        ex = os.path.join(root, "examples")
        if not os.path.isdir(ex):
            print("pqproof: the bundled examples are missing from this install", file=sys.stderr)
            return 2
        print(ex)
        return 0
    if first == "--env":
        print(env_help(root))
        return 0
    if first == "--verify":
        if len(argv) != 2:
            print("usage: pqproof --verify <out dir>", file=sys.stderr)
            return 2
        return run([sys.executable, "-I", "-B", os.path.join(root, "pqlite", "receipt.py"), "verify", argv[1]], dict(os.environ))
    if first == "impl":  # 구현 검증: 파이썬만 쓴다(bash·openssl 점검 없이, Windows 에서도)
        if len(argv) < 2 or argv[1] not in ("prompt", "judge"):
            print("usage: pqproof impl prompt [--param P ...] [-o file] | pqproof impl judge [<answers.json|kat.rsp>] [--param P] "
                  "[--pq-verify \"ARGS\"]", file=sys.stderr)
            return 2
        if "--pq-verify" in argv[2:]:  # pq-verify 가 없으면 미리 알린다(판정은 i-nist 미판정으로 남는다). 찾기만 하고 실행하지 않는다
            for w in deps.pqv_line(deps.Report(), os.environ, need=True, run_version=False).warnings:
                print(f"pqproof: warning: {w}", file=sys.stderr)
        return run([sys.executable, "-I", "-B", os.path.join(root, "prove.py")] + lang + ["--impl"] + argv[1:], child_env(root, entry=True))
    if is_windows():
        print(WINDOWS, file=sys.stderr)
        return 2
    prove = ["bash", os.path.join(root, "prove.sh")]
    if first == "doctor":
        return doctor(root)
    if first == "build-probe":
        return build_probe(root)
    if first == "mutations":
        runner = os.path.join(root, "tests", "mutations", "run_mutations.py")
        if not os.path.isfile(runner):
            print("pqproof: tests/mutations is not in this install", file=sys.stderr)
            return 2
        if not preflight(root):
            return 2
        sarif_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sarif.py")
        cmd = f'bash "{os.path.join(root, "prove.sh")}"'
        return run([sys.executable, "-I", "-B", runner, "--root", root, "--sarif", sarif_py, "--cmd", cmd] + argv[1:], child_env(root))
    if first in ("check", "inventory"):
        if len(argv) != 2:
            print(f"usage: pqproof {first} <dir|zip>", file=sys.stderr)
            return 2
        if os.path.isdir(first):  # 원본 폴더 이름이 check·inventory 이면 두 트리 판정이 아니라 이 명령으로 읽힌다(impl 도 같다)
            print(f"pqproof: '{first}' is a command here; to compare a folder named {first}, pass ./{first}", file=sys.stderr)
        if not preflight(root, inputs=argv[1:]):
            return 2
        return run(prove + lang + ["--" + first, argv[1]], child_env(root, entry=True))
    if first in ("--unit", "--selftest"):
        if not preflight(root):
            return 2
        return run(prove + argv, child_env(root))
    if first.startswith("-"):
        print(f"pqproof: unknown option {first}\n{USAGE}", file=sys.stderr)
        return 2
    if len(argv) != 2:
        print("usage: pqproof <original dir|zip> <converted dir|zip>   (pqproof --help)", file=sys.stderr)
        return 2
    if not preflight(root, inputs=argv):
        return 2
    return run(prove + lang + argv, child_env(root, entry=True))


if __name__ == "__main__":
    sys.exit(main())
