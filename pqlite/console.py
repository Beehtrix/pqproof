# Language changes screen output only. Result files must be the same bytes in every language (a language field in receipt.json would change receipt_id), so evidence code never calls this module and it is not in RULESET_FILES.
# Check row text stays Korean in the evidence (pqlite/rules.py is in the rule set hash). English is made at print time from RULES; a line that cannot be fully translated is printed whole in Korean, so no line mixes the two.
# Hangul in user values is never translated: known path values are masked first and leftover Hangul is checked outside the masks. Free text fields (why, what, reviewed_by) are not masked: a short value would hide the tool phrase with the same letters.
# Imports no other pqlite module: tests/mutations/run_mutations.py loads this file alone.
"""Console language for PQ-Proof judging commands: --lang, then PQPROOF_LANG, then the locale (Korean when the language code is ko, C or POSIX, or with no locale; English otherwise)."""
import re

LANGS = ("ko", "en")
DEFAULT = "ko"
ENV = "PQPROOF_LANG"
LOCALE_VARS = ("LC_ALL", "LC_MESSAGES", "LANG")
HANGUL = re.compile("[ᄀ-ᇿ㄰-㆏가-힣]")
STATUS_KO = {"pass": "통과", "fail": "실패", "undecided": "미판정", "na": "해당 없음", "review": "검토 필요", "check": "확인"}
STATUS_EN = {"pass": "pass", "fail": "fail", "na": "not applicable", "review": "needs review", "undecided": "undecided", "check": "check"}
KO_TO_EN = {STATUS_KO[k]: STATUS_EN[k] for k in STATUS_KO}
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
# Lengths at which the tool truncates user values, so a cut value is still masked as a user value.
CUTS = (40, 48, 60, 80, 120, 160, 200)
MAX_TEXT = 8000
OPEN, CLOSE = "\ue000", "\ue001"


class LangError(ValueError):
    pass


def choose(cli=None, env=None, locale=None):
    """--lang value (cli), PQPROOF_LANG value (env) and locale name (locale, from locale_name) -> 'ko' or 'en', in that order of precedence.
    --lang and PQPROOF_LANG take exactly 'en' or 'ko' (case and spaces are errors, as with sarif --lang); an empty variable
    counts as unset. The locale is a hint, never an error."""
    if cli is not None:
        if cli not in LANGS:
            raise LangError(f"--lang 은 en 또는 ko: {cli!r} (--lang takes en or ko)")
        return cli
    if env:
        if env not in LANGS:
            raise LangError(f"{ENV} 는 en 또는 ko: {env!r} ({ENV} takes en or ko)")
        return env
    return lang_of_locale(locale)


def locale_name(environ):
    """The locale that names the message language, in POSIX order: the first non-empty LC_ALL, LC_MESSAGES, LANG."""
    return next((environ[k].strip() for k in LOCALE_VARS if (environ.get(k) or "").strip()), "")


def lang_of_locale(name):
    # C, POSIX and no locale stay Korean: GitHub's Ubuntu runners and most containers run with C.UTF-8, and their logs
    # were Korean before the locale was read. Only the language code counts, so kok_IN (Konkani) is not Korean.
    # The code is compared without case, and '-' separates it too (ko-KR, KO_KR.UTF-8).
    code = re.split("[-_.@]", (name or "").strip(), maxsplit=1)[0].lower()
    return DEFAULT if code in ("", "ko", "c", "posix") else "en"


def split_arg(argv):
    """인자 목록에서 '--lang X'·'--lang=X' 를 떼어 (값 또는 None, 나머지). 값이 빠지면 LangError. 여러 번 주면 마지막 것."""
    rest, lang, i = [], None, 0
    while i < len(argv):
        a = argv[i]
        if a == "--lang":
            if i + 1 >= len(argv):
                raise LangError("--lang 뒤에 en 또는 ko 를 준다 (--lang needs en or ko)")
            lang, i = argv[i + 1], i + 2
            continue
        if a.startswith("--lang="):
            lang = a[len("--lang="):]
        else:
            rest.append(a)
        i += 1
    return lang, rest


def status(st, lang):
    return STATUS_EN.get(st, st) if lang == "en" else STATUS_KO.get(st, st)


def keep_values(values):
    """한글이 든 사용자 값과 도구가 잘라 적는 앞부분 → 긴 것부터 정렬한 목록(자리표로 바꿀 순서). 두 글자 미만은 뺀다
    (한 글자짜리 경로 조각이 도구 낱말 '외' 같은 것을 가리지 않게). 도구 낱말로만 된 값('확인', '원본 13')도 뺀다: 같은 글자의 도구
    문구를 가려 영어 줄에 한국어가 섞이는 것보다, 그 값이 든 줄이 한국어로 돌아가는 편이 낫다."""
    out = set()
    for v in values:
        if not isinstance(v, str) or not HANGUL.search(v):
            continue
        for w in {v, CONTROL.sub(" ", v)}:
            out.add(w.strip())
            out.update(w[:n].strip() for n in CUTS if len(w) > n)
    return sorted((v for v in out if len(v) >= 2 and HANGUL.search(v) and not _tool_words_only(v)), key=lambda x: (-len(x), x))


def _tool_words_only(v):
    return bool(PLAIN.match(v)) and all(w in TOOL_WORDS for w in HANGUL_WORD.findall(v))


def _strings(obj, *keys):
    """dict 의 keys 칸(글 또는 글 목록)에서 글만."""
    for k in keys:
        v = (obj or {}).get(k) if isinstance(obj, dict) else None
        if isinstance(v, str):
            yield v
        elif isinstance(v, list):
            yield from (x for x in v if isinstance(x, str))


LOC_HEAD = re.compile(r"^(.*?):[0-9]+(?:[- ].*)?$")
LOC_TAIL = re.compile(r":[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*$")
SKIPPED = re.compile(r"^(?:링크 (?P<link>.*?) -> (?P<target>.*?)(?: · (?:트리 밖|건너뛴 폴더))?(?: · zip 에서 풀지 않음)?"
                     r"|(?P<dir>.*)/ 파일 [0-9,]+ · 코드 [0-9,]+|(?P<big>.*) \([0-9,]+바이트\))$")


def receipt_values(r):
    """증적 하나에 든 사용자 값(경로·허용 목록 칸·TLS 대상 등). 트리 전체 경로 목록은 증적에 없으니 prove.run 이 따로 더한다."""
    vals = []
    for side in ("orig", "fixed"):
        i = (r.get("inputs") or {}).get(side) or {}
        vals += list(_strings(i, "path", "root"))
        for x in _strings(i, "skipped", "oversize"):
            m = SKIPPED.match(x)
            vals += [g for g in m.groups() if g] if m else [x]
    vals += list(_strings(r.get("changed"), "added", "removed", "modified"))
    a = r.get("allowlist") or {}
    vals += list(_strings(a, "source", "hybrid", "legacy", "composite", "imports"))
    for e in a.get("entries") or []:
        locs = list(_strings(e, "where", "allowed", "review", "orig"))
        vals += locs + [LOC_TAIL.sub("", x) for x in locs]
        vals += [t.get("path") for t in e.get("targets") or [] if isinstance(t, dict)]
    w = r.get("weakening") or {}
    vals += [x.get("path", "") for x in w.get("review") or [] if isinstance(x, dict)]
    vals += [d.split(": ", 1)[0] for d in w.get("deny") or [] if isinstance(d, str)]
    for side in ("orig", "fixed"):
        j = (r.get("java") or {}).get(side) or {}
        lst = j.get("listed") or {}
        vals += [x.split(" ", 1)[-1] for x in lst.get("left") or [] if isinstance(x, str)]
        vals += list(_strings(lst, "name_rule", "composite")) + list(_strings(j.get("tests"), "lines"))
        vals += [x.get("loc", "") for x in lst.get("lines") or [] if isinstance(x, dict)]
    t = r.get("tls") or {}
    for sig in list(_strings(t, "signals", "client_signals")):
        m = LOC_HEAD.match(sig)
        vals.append(m[1] if m else sig)
    for x in (t.get("targets") or []) + (t.get("baseline") or []):
        vals += list(_strings(x, "target", "addr", "servername"))
    p = r.get("params") or {}
    vals += list(_strings(p, "exclude", "allow", "recon", "residue", "tls_targets", "tls_targets_orig", "systems"))
    for d in (r.get("systems") or {}).get("systems") or []:
        vals += list(_strings(d, "name", "paths", "tls", "owner", "plan"))
    ex = r.get("excluded") or {}
    vals += list(_strings(ex, "files_orig", "files_fixed", "app_roots", "recon_file"))
    im = r.get("impl") or {}
    vals += list(_strings(im.get("input"), "path"))
    nist = im.get("nist") or {}
    vals += list(_strings(nist, "executable", "report")) + list(_strings(nist.get("library"), "path"))
    vals += list(_strings(nist.get("summary"), "target"))
    return vals


# Rules apply top to bottom: put a longer phrase before a shorter one. The optional third field lists the groups that hold user values (their Hangul is not translated). Bound such a group with fixed tool text on both sides, or it swallows tool text that then stays untranslated. English wording follows src/pqproof/sarif.py and guide/outputs.md.
N = r"(-?[0-9][0-9,]*)"
NN = r"(-?[0-9][0-9,]*|None)"


def _status_word(m):
    return KO_TO_EN[m[1]]


def _pl(n, word):
    """'1 file'·'2 files': 숫자 뒤 영어 낱말의 단복수."""
    return f"{n} {word}" + ("" if n == "1" else "s")


def _days(m):
    return f": expires {'today' if m[1] == '0' else 'in ' + _pl(m[1], 'day')} ({m[2]})"


_RULE_TABLE: list[tuple] = [
    (r"단일 트리 점검: 공통 파일·원본 근거·사라진 파일은 보지 않음",
     "one-tree check: common files, evidence in the original and vanished files are not looked at"),
    (r"단일 트리 점검: 바뀐 파일이 없어 보지 않음", "one-tree check: there are no changed files to look at"),
    (r"공통 파일이 절반 미만: 다른 서비스이거나 폴더 깊이가 다르다\(zip 최상위 한 겹, repo 안 하위 폴더 등\)",
     "fewer than half of the files are common: another service, or a different folder depth (one top folder in a zip, a subfolder "
     "in the repository and similar)"),
    (r"원본에서 고전 (키 교환을|공개키를) 하나도 못 찾았고 TLS 실측도 없다: 도구가 이 언어·프레임워크를 못 보는 것일 수 있다"
     r"\(tables/cbom-orig\.csv 와 artifacts/cbom-orig/ 를 사람이 확인하거나 SCOPE·TLS_TARGETS를 맞춘다\)",
     lambda m: (f"no classical {'key exchange' if m[1] == '키 교환을' else 'public key'} found in the original and no TLS measurement: "
                "the tool may not see this language or framework (check tables/cbom-orig.csv and artifacts/cbom-orig/ by hand, "
                "or set SCOPE and TLS_TARGETS)")),
    (r"원본 막는 위치가 있던 파일 중 고친 판에서 사라진 것 " + N + r"개: ",
     r"files with blocking locations in the original that are gone from the converted tree \1: "),
    (r"\(기능을 지워서 0이 된 것이 아닌지 확인\)", " (check that the count is not 0 because a feature was deleted)"),
    (r"검사 밖을 가리키는 링크 " + N + r"개\(이 도구는 따라가지 않고 빌드 도구는 따라간다\): ",
     r"links pointing outside the scan \1 (this tool does not follow them, build tools do): "),
    (r"\(트리 밖\)", " (outside the tree)"),
    (r"\(건너뛴 폴더\)", " (skipped folder)"),
    (r"건너뛴 폴더 " + N + r"곳에 코드 파일 " + N + r"개\(빌드 산출물·받아 둔 의존성·가상 환경으로 보고 검사하지 않음, scan/skip-dirs\): ",
     lambda m: (f"{_pl(m[2], 'code file')} in {_pl(m[1], 'skipped folder')} (read as build output, vendored dependencies or virtual "
                "environments and not scanned, scan/skip-dirs): ")),
    (r"(?<=: |, )([^,]+?)/ " + N + r"개(?=, | 외|$| · )", lambda m: f"{m[1]}/ " + _pl(m[2], "file"), (1,)),
    (r"크기 한도\(" + N + r"바이트\)를 넘어 scan\.py·약화·허용 검사가 건너뛴 코드·설정 파일 " + N
     + r"개\(cbom-scan\.sh·residue\.sh 는 읽음, MAX_FILE_MIB 로 한도를 올린다\): ",
     r"code and config files over the size limit (\1 bytes) that scan.py, the weakening check and the allowlist check skipped \2 "
     r"(cbom-scan.sh and residue.sh read them; MAX_FILE_MIB raises the limit): "),
    (r" \(" + N + r"바이트\)(?=, | 외|$| · )", r" (\1 bytes)"),
    (r"코드·폴더 링크는 내용을 보지 못해 판정할 수 없다\(대상을 트리에 넣거나 링크를 지운다\)",
     "a code or folder link cannot be judged because its contents are not seen (put the target in the tree or remove the link)"),
    (r"공통 파일 " + N + "/" + N, r"common files \1/\2"),
    (r"원본 막는 위치 " + N + r"(?= · |$)", r"original blocking locations \1"),
    (r"원본 공개키 code " + N, r"original public-key code \1"),
    (r"TLS 실측 대상 " + N, r"TLS targets measured \1"),
    (r"남은 고전 키 교환 " + N + r"곳\(원본 " + N + r"\)", r"classical key exchange left \1 (original \2)"),
    (r"막는 위치 " + N + r"곳\(원본 " + N + r"\)", r"blocking locations \1 (original \2)"),
    (r"주석·테스트 " + N + r"\(시험 " + N + r"\)", r"comment or test \1 (tests \2)"),
    (r"주석·테스트 " + N, r"comment or test \1"),
    (r"검토 필요 " + N + r"\(", r"needs review \1 ("),
    (r"허용 목록의 쓰기 경로: ", "write paths in the allowlist: "),
    (r"복합 서명 " + N + r"곳: ", r"composite signatures \1: "),
    (r"열지 못한 키 자료·못 읽은 공개키 API " + N + r"곳: ",
     r"key material that could not be opened or public-key APIs whose algorithm could not be read \1: "),
    (r"112비트 미만 고전 키 " + N + r"곳\(허용 안 함\)", r"classical keys under 112 bits \1 (never allowed)"),
    (r"PQ/PQ 하이브리드 " + N + "곳", r"PQ/PQ hybrids \1"),
    (r"원본 cbom-scan 실패", "cbom-scan failed on the original"),
    (r"원본 스캔을 끝내지 못해 원본 근거와 사라진 파일을 볼 수 없다",
     "the scan of the original did not finish, so its evidence and the files that vanished cannot be read"),
    (r"cbom-scan 실패", "cbom-scan failed"),
    (r"본 파일 " + N, r"files read \1"),
    (r"원본 TLS 서버 신호 " + N + r"곳\((.*?)\)이 고친 판에서 0: TLS를 걷어 냈는지 사람이 확인\(TLS 제거는 약화다\. 일부러 앞단으로 "
     r"옮겼으면 그 앞단 주소를 TLS_TARGETS로\)",
     r"TLS server signals in the original \1 (\2), 0 in the converted tree: check by hand whether TLS was taken out (removing TLS "
     r"is a weakening; if TLS moved to a front end on purpose, give that front end's address in TLS_TARGETS)"),
    (r"TLS 서버 신호 0, 클라이언트 TLS 신호 " + N + r"곳\((.*?)\): tls_probe는 서버만 잰다\. 이 클라이언트가 X25519MLKEM768을 "
     r"제시하는지\(jdk\.tls\.namedGroups·BCJSSE·Go CurvePreferences 등\) 사람이 확인",
     r"TLS server signals 0, client TLS signals \1 (\2): tls_probe measures servers only. Check by hand whether this client offers "
     r"X25519MLKEM768 (jdk.tls.namedGroups, BCJSSE, Go CurvePreferences and similar)"),
    (r"TLS 서버·클라이언트 신호 0", "TLS server and client signals 0"),
    (r"TLS 서버 신호 " + N + r"곳인데 TLS_TARGETS 없음", r"TLS server signals \1 but no TLS_TARGETS"),
    (r"TLS 실측을 믿을 수 없음: ", "the TLS measurement cannot be trusted: "),
    (r"함께 제시 양성 대조 실패\(참조 서버에서 (\S+?)가 나와야 한다\):",
     r"combined-offer positive control failed (the reference server must negotiate \1):"),
    (r"함께 제시 음성 대조 실패\(기존 그룹을 먼저 고르는 참조 서버에서 X25519가 나와야 한다\):",
     "combined-offer negative control failed (the reference server that prefers a classical group must negotiate X25519):"),
    (r"함께 제시 음성 대조 실패\(P-384를 먼저 고르는 참조 서버에서 P-384가 나와야 한다\):",
     "combined-offer negative control failed (the reference server that prefers P-384 must negotiate P-384):"),
    (r"양성 대조 실패\(참조 서버에서 (\S+?)가 나와야 한다\):", r"positive control failed (the reference server must negotiate \1):"),
    (r"음성 대조 실패\(하이브리드 전용 클라이언트가 X25519 전용 참조 서버에 붙었다고 함, 이 자리의 탐침 출력은 믿을 수 없다\):",
     "negative control failed (the hybrid-only client reports a connection to the X25519-only reference server, so the probe output "
     "cannot be trusted here):"),
    (r"음성 대조 실패\(고전 X25519 핸드셰이크가 나와야 한다\):", "negative control failed (a classical X25519 handshake is expected):"),
    (r"참조 인증서를 못 만듦: ", "could not make the reference certificate: "),
    (r"컨테이너 모드 준비 실패: docker inspect (\S+) 실패:", r"container mode setup failed: docker inspect \1 failed:", (1,)),
    (r"컨테이너 모드 준비 실패: ", "container mode setup failed: "),
    (r"tls_probe 도구 오류\((.*?)\), 핸드셰이크 결과로 읽지 않음", r"tls_probe tool error (\1), not read as a handshake result"),
    (r"tls_probe 바이너리 판이 (알 수 없음|\S+?)인데 이 도구는 (\S+) 이 필요하다\. 다시 빌드하거나\(pqproof build-probe, 소스에서는 bash "
     r"build-probe\.sh\) 같은 판 릴리스 바이너리로 PROBE_BIN_DIR 을 바꾼다",
     lambda m: (f"the tls_probe binary is version {'unknown' if m[1] == '알 수 없음' else m[1]} and this tool needs {m[2]}. Rebuild it "
                "(pqproof build-probe, from source bash build-probe.sh) or point PROBE_BIN_DIR to the release binaries of that version")),
    (r"하이브리드 전용 제시에 (\S+?)가 아님\(", r"the hybrid-only offer did not negotiate \1 ("),
    (r"프로토콜이 TLS 1\.3이 아님\(", "the protocol is not TLS 1.3 ("),
    (r"옛 클라이언트\((X25519,P-256(?:,P-384)?)\) 접속이 고전 그룹이 아님\(", r"the old client (\1) did not get a classical group ("),
    (r"옛 클라이언트\((X25519,P-256(?:,P-384)?)\)가 붙었다\(", r"the old client (\1) connected ("),
    (r"함께 제시\((\S+?)\)에 붙었다는데 협상 그룹 줄이 없음", r"the combined offer (\1) reports a connection without a group line"),
    (r"인증서 공개키가 (\S+?)가 아님\(", r"the certificate public key is not \1 ("),
    (r"잎 인증서 서명 알고리즘\(발급 CA 키\)이 (\S+?)가 아님\(", r"the leaf certificate signature algorithm (the issuing CA key) is not \1 ("),
    (r"함께 제시\((\S+?)\)에 서버가 기존 그룹을 고름\(", r"the combined offer (\1) made the server pick a classical group ("),
    (r"함께 제시\((\S+?)\)에 (\S+?)가 아님\(", r"the combined offer (\1) did not negotiate \2 ("),
    (r"인증서 검증 실패로 재지 못함\(하이브리드 전용 제시, ", "not measured, certificate verification failed (hybrid-only offer, "),
    (r"인증서 검증 실패로 재지 못함\(옛 클라이언트, ", "not measured, certificate verification failed (old client, "),
    (r"인증서 검증 실패로 재지 못함\(함께 제시, ", "not measured, certificate verification failed (combined offer, "),
    (r"서버 인증서를 믿을 CA 를 '#/절대경로/ca\.pem' 으로 주거나, 더 약한 처음 본 인증서 믿기를 '#tofu' 로 명시",
     "give the CA to trust for the server certificate as '#/abs/path/ca.pem', or opt in to the weaker trust on first use with '#tofu'"),
    (r"OpenSSL 3\.5 교차 확인이 다름: ", "the OpenSSL 3.5 cross-check disagrees: "),
    (r" \(OpenSSL 인증서 검증 실패\)", " (OpenSSL certificate verification failed)"),
    (r" / 함께 제시 ", " / combined offer "),
    (r" / 사슬 서명 ", " / chain signatures "),
    (r" / 검증 사슬 키 ", " / verified chain keys "),
    (r" / 옛 클라이언트 거부", " / old client refused"),
    (r" / 옛 클라이언트 ", " / old client "),
    (r"잰 대상 " + N + r"개, 고친 판 TLS 서버 신호 " + N + r"곳\(신호마다 대상이 있는지 사람이 확인\)",
     r"targets measured \1, TLS server signals in the converted tree \2 (check by hand that each signal has a target)"),
    (r"클라이언트 TLS 신호 " + N + r"곳은 재지 않음", r"client TLS signals \1 not measured"),
    (r"OpenSSL 교차 확인 불가\(3\.5 미만이거나 컨테이너 모드, tls_probe 결과만\)",
     "no OpenSSL cross-check (OpenSSL below 3.5 or container mode, tls_probe result only)"),
    (r"컨테이너 모드의 system 신뢰는 대상 이미지의 신뢰 저장소\(대상이 고를 수 있다, CA 파일을 주면 그 CA 만 믿는다\)",
     "system trust in container mode is the target image's trust store (the target can choose it; with a CA file only that CA is "
     "trusted)"),
    (r"tls_probe 릴리스 빌드\(해시 일치\)", "tls_probe release build (hash matches)"),
    (r"tls_probe 릴리스 빌드 아님\(직접 빌드했거나 바뀐 바이너리, 사람이 확인\)",
     "tls_probe not a release build (built locally or a changed binary, needs a manual check)"),
    (r"tls_probe 릴리스 해시 목록 없음\(소스에서 실행\)", "tls_probe without a release hash list (run from source)"),
    (r"범위 밖 · 참고로 공개키 code " + NN + r"\(원본 " + NN + r"\)", r"out of scope · for reference, public-key code \1 (original \2)"),
    (r"residue를 못 돌림", "residue did not run"),
    (r"공개키 code " + NN + r"\(원본 " + NN + r"\)", r"public-key code \1 (original \2)"),
    (r"보안레벨 3 미만 " + N, r"PQC below NIST level 3: \1"),
    (r"범주 3 미만 " + N, r"PQC below NIST level 3: \1"),  # wording in old evidence (tests/golden/evidence/f1-public-a)
    (r"레거시 쓰기 " + N, r"legacy writes \1"),
    (r"residue code " + N + r"에서 허용 목록 " + N + r"·하이브리드 " + N + r"·검토 필요 " + N + r"줄 뺌",
     r"residue code \1 minus allowlist \2, hybrid \3 and needs review \4 lines"),
    (r"residue 가 허용했지만 이름 규칙·같은 줄 ML-KEM 에 안 맞는 " + N + r"줄\(주석에만 legacy·ML-KEM, 쓰기 경로\)을 다시 셈",
     r"\1 lines that residue allowed but that fit neither the name rule nor ML-KEM on the same line (legacy or ML-KEM only in a "
     r"comment, write paths) counted again"),
    (r"복합 서명 " + N + r"줄 검토 필요\(줄 수에는 안 넣음\): ", r"composite signature lines that need review \1 (not in the line count): "),
    (r": 남은 LEFT ", ": LEFT "),
    (r"시험 경로 코드 " + N + r"줄\(판정에 안 넣고 따로 셈: ", r"test path code lines \1 (counted separately, not judged: "),
    (r"API (\S+) " + N + "곳", lambda m: f"API {m[1]} at {_pl(m[2], 'location')}"),
    (r" → b-tls (통과|실패|미판정|해당 없음|검토 필요|확인)", lambda m: " → b-tls " + KO_TO_EN[m[1]]),
    (r"줄을 허용한 항목 0", "entries that allow a line 0"),
    (r"허용 목록 없음", "no allowlist"),
    (r"허용 항목 " + N + r"건 중 사람 확인 전 " + N + r"건: ", r"allowed entries \1, without human review \2: "),
    (r"허용 항목 " + N + r"건 모두 사람 확인", r"allowed entries \1, all with human review"),
    (r"예외 항목 " + N + r"건 중 잔여 위험·보완통제·교체 계획을 다 적은 것 " + N + "건",
     r"exception entries \1, with residual risk, compensating control and replacement plan all written \2"),
    (r"고친 판에서 안 쓰인 항목 " + N + r"건\(원본 고전 " + N + r"줄을 덮음, 사람 확인 전\): ",
     r"entries unused in the converted tree \1 (covering \2 classical lines in the original, without human review): "),
    (r" \(고친 판에서 무효\)", " (invalid in the converted tree)"),
    (r" \(고친 판에서 제외 파일\)", " (excluded file in the converted tree)"),
    (r" \(고친 판에서 트리 밖\)", " (outside the converted tree)"),
    (r"만료된 항목 " + N + "건: ", r"expired entries \1: "),
    (r"이름 규칙\(legacy\)으로만 허용한 곳 " + N + r"곳\(허용 목록 항목·사람 확인 없음\): ",
     lambda m: f"{_pl(m[1], 'location')} allowed by the name rule (legacy) alone (no allowlist entry, no human review): "),
    (r"^허용 목록 파일 없음: (.+)$", r"allowlist file not found: \1", (1,)),
    (r"^허용 목록을 못 읽음\((\w+)\): (.*)$", r"the allowlist cannot be read (\1): \2", (2,)),
    (r"허용 목록이 배열이 아님\(항목 배열 또는 (\{\"unconverted\": \[\.\.\.\]\})\)", r"the allowlist is not an array (a list of entries or \1)"),
    (r"^목록 맨 위의 모르는 칸 (.*) 은 읽지 않는다\(guide/allowlist\.md\)$", r"unknown top-level fields \1 are not read (guide/allowlist.md)",
     (1,)),
    (r"^(#[0-9]+) 모르는 칸 (.*) 은 읽지 않는다\(guide/allowlist\.md\)$", r"\1 unknown fields \2 are not read (guide/allowlist.md)", (2,)),
    (r"^(#[0-9]+) (\w+) 가 비었거나 글이 아니거나 제어 문자가 있다: 읽지 않는다",
     r"\1 \2 is empty, not text or has control characters: not read"),
    (r"^(#[0-9]+) kind (.*) 은 정해 둔 낱말이 아니다\(([a-z, -]*)\)$", r"\1 kind \2 is not one of the known kinds (\3)", (2,)),
    (r"^(#[0-9]+) expires_at 이 YYYY-MM-DD 날짜가 아니다\((.*)\): 만료를 보지 않는다$",
     r"\1 expires_at is not a YYYY-MM-DD date (\2): expiry is not checked", (2,)),
    (r": ([0-9]{4}-[0-9]{2}-[0-9]{2}) 에 만료됨\(r-allow 검토 필요, REQUIRE_REVIEW=1 이면 실패\)$",
     r": expired on \1 (r-allow needs review, fails with REQUIRE_REVIEW=1)"),
    (r": " + N + r"일 뒤\(([0-9]{4}-[0-9]{2}-[0-9]{2})\) 만료$", _days),
    (r"^(#[0-9]+) reviewed_at 이 미래 날짜\(([^)]*)\)$", r"\1 reviewed_at is a future date (\2)", (2,)),
    (r"^(#[0-9]+) 사람 확인 칸을 받지 않음\(", r"\1 review fields not accepted ("),
    (r"\): 사람 확인 전으로 셈$", "): counted as still needing human review"),
    (r"reviewed_by 가 없거나 비었음\(사람 이름·계정을 reviewed_at 과 함께 적는다\)",
     "reviewed_by is missing or empty; write a person's name or account together with reviewed_at"),
    (r"reviewed_by 에 줄바꿈·제어 문자", "reviewed_by has a line break or control character"),
    (r"reviewed_at 없음\(reviewed_by 와 함께 적는다\)", "no reviewed_at; write it together with reviewed_by"),
    (r"reviewed_at 이 ISO 8601 날짜·시각이 아님: (.*?)(?=\)(?::|$))", r"reviewed_at is not an ISO 8601 date and time: \1", (1,)),
    (r"^(#[0-9]+) reviewed_digest 가 지금 항목과 다름\(확인 뒤 where·what·why·kind 가 바뀜\): 사람 확인 전으로 셈\. 지금 값 ",
     r"\1 reviewed_digest does not match the entry (where, what, why or kind changed after the review): counted as still needing "
     r"human review. Current value "),
    (r"^(#[0-9]+) reviewed_at (\S+) 이 REVIEW_MAX_AGE_DAYS=" + N + r" 보다 오래됨: 사람 확인 전으로 셈$",
     r"\1 reviewed_at \2 is older than REVIEW_MAX_AGE_DAYS=\3: counted as still needing human review", (2,)),
    (r"^목록 맨 위 사람 확인 칸을 받지 않음\(", "the review fields at the top of the list are not accepted ("),
    (r"^목록 맨 위 사람 확인 칸에 reviewed_digest 가 없음\(어느 항목을 확인했는지 묶이지 않음\)",
     "the review fields at the top of the list have no reviewed_digest (not tied to the entries that were reviewed)"),
    (r"^목록 맨 위 reviewed_digest 가 지금 목록과 다름\(확인 뒤 항목을 더하거나 고침\)",
     "reviewed_digest at the top of the list does not match the list (entries added or changed after the review)"),
    (r"^목록 맨 위 reviewed_at (\S+) 이 REVIEW_MAX_AGE_DAYS=" + N + r" 보다 오래됨",
     r"reviewed_at \1 at the top of the list is older than REVIEW_MAX_AGE_DAYS=\2"),
    (r": 자기 칸이 없는 항목 " + N + r"건을 사람 확인 전으로 셈\. 지금 값 reviewed_digest=",
     r": entries without their own review fields, counted as still needing human review: \1. Current value reviewed_digest="),
    (r"^허용 무효 (#[0-9]+) \(where 없음\): ", r"allowlist entry invalid \1 (no where): "),
    (r"^허용 무효 (#[0-9]+) ", r"allowlist entry invalid \1 "),
    (r": 항목이 객체가 아님$", ": the entry is not an object"),
    (r": where 없음$", ": no where"),
    (r": why\(사유\) 없음$", ": no why (reason)"),
    (r": where 를 못 읽음$", ": where cannot be read"),
    (r": 파일 없음: (.+)$", r": no such file: \1", (1,)),
    (r": '(.*)'가 파일 " + N + r"개에 걸림\((.*)\): 경로를 더 적는다$", r": '\1' matches \2 files (\3): write more of the path", (1, 3)),
    (r": 줄 범위를 줬지만 글 파일이 아님: (.+)$", r": a line range on a file that is not text: \1", (1,)),
    (r": 범위 밖 줄: (.+) \(파일 " + N + r"줄\)$", r": lines out of range: \1 (the file has \2 lines)", (1,)),
    (r": 코드 파일을 글롭으로 허용하지 않는다\((.*)\): '파일:시작-끝'으로 적는다$",
     r": a glob does not allow code files (\1): write 'file:start-end'", (1,)),
    (r"넓은 범위 " + N + "줄", r"wide range \1 lines"),
    (r"코드 파일 전체", "whole code file"),
    (r"트리 밖 자리는 건너뜀: (.+)$", r"places outside the tree skipped: \1", (1,)),
    (r": 고친 판에서 덮은 고전 줄 0\(안 쓰인 항목\)", ": covers 0 classical lines in the converted tree (unused entry)"),
    (r": 고친 판에서는 무효라 아무것도 허용하지 않는다\(안 쓰인 항목으로 셈\)",
     ": invalid in the converted tree, so it allows nothing (counted as unused)"),
    (r": 고친 판에서는 검사 범위 밖\(제외 파일\)라 아무것도 허용하지 않는다\(안 쓰인 항목으로 셈\)",
     ": out of the scan in the converted tree (excluded file), so it allows nothing (counted as unused)"),
    (r": 고친 판에서는 트리 밖라 아무것도 허용하지 않는다\(안 쓰인 항목으로 셈\)",
     ": outside the converted tree, so it allows nothing (counted as unused)"),
    (r"\. 원본에서는 고전 " + N + r"줄을 덮는다\(", lambda m: f". In the original it covers {_pl(m[1], 'classical line')} ("),
    (r"\): 이 목록을 원본 같은 다른 트리에 대면 그 줄을 가린다\. 사람 확인 전으로 센다",
     "): applied to another tree, such as the original, this list would hide those lines. Counted as still needing human review"),
    (r"\. 쓰지 않는 항목이면 목록에서 지운다\(REQUIRE_REVIEW=1 이면 실패\)$",
     ". Remove the entry from the list when it is not used (fails with REQUIRE_REVIEW=1)"),
    (r"^(#[0-9]+) kind exception 인데 (.*?) 칸이 없다\(남겨 둔 곳의 잔여 위험·보완통제·교체 계획, guide/allowlist\.md\)$",
     r"\1 kind exception without the \2 fields (residual risk, compensating control and replacement plan of what stays, "
     r"guide/allowlist.md)"),
    (r"^recon\.json을 못 읽음\((\w+)\): (.+)$", r"recon.json cannot be read (\1): \2", (2,)),
    (r"^EXCLUDE (.*): 앱 폴더 밖이거나 앱 루트를 몰라 뺄 것 없음\(상대 글롭으로 준다\)$",
     r"EXCLUDE \1: outside the app folder, or the app root is unknown, so nothing is excluded (give a relative glob)", (1,)),
    (r"^EXCLUDE (.*): recon\.json 에서 이미 뺀 글롭$", r"EXCLUDE \1: a glob recon.json already excludes", (1,)),
    (r"^EXCLUDE (.*): 전부 빼는 글롭이라 무시\(빈 트리로 통과하는 꼴을 막는다\)$",
     r"EXCLUDE \1: a glob that excludes everything is ignored (so an empty tree cannot pass)", (1,)),
    (r"^코드·설정 파일 " + N + r"개는 제외 글롭에 걸려도 검사한다: ", r"code and config files matched by an exclude glob are still scanned (\1): "),
    (r"^(.*): 앱 폴더\(모름\) 밖이라 뺄 것 없음$", r"\1: outside the app folder (unknown), nothing to exclude", (1,)),
    (r"^(.*): 앱 폴더\((.*)\) 밖이라 뺄 것 없음$", r"\1: outside the app folder (\2), nothing to exclude", (1, 2)),
    (r"^(.*): 앱 폴더 자체라 빼지 않음$", r"\1: the app folder itself, not excluded", (1,)),
    (r"^(.+) → ([^→]+/\*\*)$", r"\1 → \2", (1, 2)),  # identity rule: marks both sides as user values (allowlist.from_recon)
    (r"\(앱 모름\)", "(app unknown)"),
    (r"답안을 주지 않았다\(KpqC KAT 대조를 하지 않음\)", "no answer was given (no KpqC KAT comparison)"),
    (r"--pq-verify 를 주지 않았다\(NIST 구현 감사를 하지 않음\)", "--pq-verify was not given (no NIST implementation audit)"),
    (r"자기 점검 실패: ", "self-check failed: "),
    (r"판정할 파라미터가 없다", "no parameter set to judge"),
    (r"prompt_sha256 이 이 도구의 KAT 목록으로 만든 문제지와 다르다\(pqproof impl prompt 로 다시 받아 답한다\)",
     "prompt_sha256 differs from the question sheet this tool's KAT list makes (get it again with pqproof impl prompt and answer it)"),
    (r"문제지에 없는 문항 id " + N + r"개: (.+?)(?= · |$)", r"item ids not on the question sheet \1: \2", (2,)),
    (r"답안이 " + N + r"바이트로 상한 " + N + r"바이트\(64 MiB\)를 넘는다", r"the answer is \1 bytes, over the limit of \2 bytes (64 MiB)"),
    (r"답안 JSON 을 읽을 수 없다: ", "the answer JSON cannot be read: "),
    (r"답안 JSON 이 객체가 아니다", "the answer JSON is not an object"),
    (r"답안 format 이 (.*?) 가 아니다", r"the answer format is not \1"),
    (r"답안에 모르는 칸이 있다: (.+?)(?= 외 [0-9]+개$|$)", r"the answer has unknown fields: \1", (1,)),
    (r"implementation 은 500자 이하 글이거나 null 이어야 한다", "implementation must be text of at most 500 characters, or null"),
    (r"implementation 에 인쇄할 수 없는 글자\(줄바꿈·제어 문자·양방향 제어\)가 있다",
     "implementation has characters that cannot be printed (line breaks, control or bidirectional control characters)"),
    (r"(?<!\S)답 (\S+): 객체가 아니다", r"answer \1: not an object", (1,)),
    (r"(?<!\S)답 (\S+): ok 는 true 나 false 여야 한다", r"answer \1: ok must be true or false", (1,)),
    (r"(?<!\S)답 (\S+): (\S+) 가 짝수 자리 16진수가 아니다", r"answer \1: \2 is not hex with an even number of digits", (1,)),
    (r"(?<!\S)답 (\S+): 모르는 칸 (.+?)(?= · |$)", r"answer \1: unknown field \2", (1, 2)),
    (r"prompt_sha256 이 소문자 16진수 64자가 아니다", "prompt_sha256 is not 64 lower-case hex digits"),
    (r"params 가 겹치지 않는 파라미터 이름 목록이 아니다", "params is not a list of distinct parameter set names"),
    (r"answers 가 객체가 아니다", "answers is not an object"),
    (r"모르는 파라미터 (.+?)( 외 [0-9]+개)?\(문제지는 pqproof impl prompt 가 낸 정식 이름을 쓴다\)",
     r"unknown parameter sets \1\2 (the question sheet uses the names pqproof impl prompt gives)", (1,)),
    (r"파라미터를 정할 수 없다: ", "cannot tell the parameter set: "),
    (r"\. --param 으로 준다", ". Give it with --param"),
    (r"\.rsp 에 레코드가 0건이다", "the .rsp has 0 records"),
    (r"\.rsp 에 ASCII 밖의 바이트가 있다\(위치 " + N + r"\)", r"the .rsp has a byte outside ASCII (position \1)"),
    (r"\.rsp 에 ASCII 밖의 글자가 있다", "the .rsp has a character outside ASCII"),
    (r"\.rsp 를 읽을 수 없다: ", "the .rsp cannot be read: "),
    (r"\.rsp 레코드를 정규화할 수 없다: ", "the .rsp records cannot be normalized: "),
    (r"" + N + r"행: '키 = 값' 꼴이 아니다: ", r"line \1: not of the form 'key = value': "),
    (r"" + N + r"행: 한 레코드에 (\S+) 가 두 번 있다", r"line \1: \2 appears twice in one record"),
    (r"" + N + r"행: 첫 count 줄 앞에 (\S+) 가 있다", r"line \1: \2 before the first count line"),
    (r"" + N + r"행: 레코드가 상한 " + N + r"건을 넘는다\(참조 KAT 는 100건\)",
     r"line \1: more records than the limit of \2 (a reference KAT has 100)"),
    (r"키와 값은 문자열이어야 한다\((.*?)\)$", r"key and value must be strings (\1)"),
    (r"키 이름이 " + N + r"자로 상한 " + N + r"자를 넘는다: ", r"the key name is \1 characters, over the limit of \2: "),
    (r"키 이름이 아니다: ", "not a key name: "),
    (r"(?<!\S)(\S+) 는 10진 정수여야 한다: ", r"\1 must be a decimal integer: "),
    (r"(?<!\S)(\S+) 가 " + N + r"자리로 상한 " + N + r"자리를 넘는다", r"\1 has \2 digits, over the limit of \3"),
    (r"(?<!\S)(\S+) 가 16진수가 아니다: ", r"\1 is not hex: "),
    (r"(?<!\S)(\S+) 의 16진수 자릿수가 홀수다\(" + N + r"자\)", r"\1 has an odd number of hex digits (\2)"),
    (r"정규화 뒤 키 (\S+) 가 겹친다", r"key \1 repeats after normalization"),
    (r"record_digest 꼴이 아니다: ", "not of the record_digest form: "),
    (r"(?<![\w])" + N + r"행: ", r"line \1: "),
    (r"(?<!\S)(\S+): JSON 이 아니다\(문법 오류\. 위치는 python3 -m json\.tool 로 본다\)", r"\1: not JSON (syntax error; python3 -m json.tool shows where)"),
    (r"(?<!\S)(\S+): UTF-8 BOM 으로 시작한다", r"\1: starts with a UTF-8 BOM"),
    (r"(?<!\S)(\S+): UTF-8 이 아니다\(위치 " + N + r"\)", r"\1: not UTF-8 (position \2)"),
    (r"(?<!\S)(\S+): 키 (.+) 가 두 번 있다$", r"\1: key \2 appears twice", (2,)),
    (r"(?<!\S)(\S+): (\S+) 는 JSON 숫자가 아니다", r"\1: \2 is not a JSON number"),
    (r"(?<!\S)(\S+): 숫자가 " + N + r"자로 상한 " + N + r"자를 넘는다", r"\1: a number is \2 characters, over the limit of \3"),
    (r"(?<!\S)(\S+): 값이 너무 깊게 겹쳐 있다\(파이썬 재귀 한도\)", r"\1: values are nested too deeply (Python recursion limit)"),
    (r"(?<!\S)(\S+): 읽다가 메모리가 모자랐다", r"\1: ran out of memory while reading"),
    (r"(?<!\S)pq-verify 보고서(?=: )", "pq-verify report"),
    (r"(?<!\S)답안(?=: )", "answers"),
    (r"맞는 판 없음\(", "no version matches ("),
    (r", 첫 불일치 ", ", first mismatch "),
    (r"(?<!\S)(\S+) 일치\(", r"\1 matches ("),
    (r"문항 " + N + "/" + N, r"items \1/\2"),
    (r"레코드 " + N + r"건\(참조 " + N + r"건\)", r"records \1 (reference \2)"),
    (r"레코드 " + N + r"건뿐\(" + N + r"건 필요\)\. 있는 " + N + r"건은 (.*?) 와 일치",
     lambda m: f"only {_pl(m[1], 'record')} ({m[2]} needed); {'it matches' if m[3] == '1' else 'they match'} {m[4]}"),
    (r" 와 (?=[^:·]* 모두 일치: 이 답안으로는)", " and "),
    (r" 와 일치", " match"),
    (r"알려진 변형 ", "known variant "),
    (r"최신판 ", "latest "),
    (r"옛 판 ", "older version "),
    (r" 모두 일치: 이 답안으로는 판을 가를 수 없다\(derand 문항 결과를 함께 내거나 \.rsp 를 낸다\)",
     " all match: this answer cannot tell the versions apart (add the derand item results or give the .rsp)"),
    (r": 받아 줄 판\((.*?)\)이 아니다", r": not an accepted version (\1)"),
    (r"\(받아 줄 판은 프로필의 impl_accept 가 정한다\. 이 판도 받으려면 (.*?) 항목을 더한다\)",
     r" (the profile's impl_accept sets the accepted versions; add \1 to accept this version too)"),
    (r"문항과 맞지 않는 답 " + N + r"개: (\S+)\(받는 칸 (.*?)\)", r"answers that do not fit their item \1: \2 (fields \3)"),
    (r"답 없는 문항 " + N + r"개: ", lambda m: f"{_pl(m[1], 'item')} without an answer: "),
    (r"변조 서명을 받아들임: ", "accepted a tampered signature: "),
    (r": 받아 줄 판이 없다", ": no accepted version"),
    (r": 받아 줄 판에 발췌가 없어 정답 답안을 만들 수 없다", ": the accepted version has no excerpt, so no correct answer can be made"),
    (r": 받아 줄 판 (\S+) 의 정답 답안이 통과하지 않았다\(", r": the correct answer of the accepted version \1 did not pass ("),
    (r": 받아 줄 판 (\S+) 의 record_digests 가 통과하지 않았다\(", r": the record_digests of the accepted version \1 did not pass ("),
    (r": 한 바이트 바꾼 답안이 실패하지 않았다\(", ": an answer with one changed byte did not fail ("),
    (r": 한 레코드를 바꾼 답안이 실패하지 않았다\(", ": an answer with one changed record did not fail ("),
    (r"pq-verify 를 돌리지 않았다", "pq-verify did not run"),
    (r"시간 초과\(" + N + r"초 안에 끝나지 않아 멈췄다\)", r"timed out (stopped after \1 seconds)"),
    (r"pq-verify 를 띄우지 못했다\(", "pq-verify could not be started ("),
    (r"pq-verify 입력 오류\(종료 2\): ", "pq-verify input error (exit 2): "),
    (r"pq-verify 가 보고서를 쓰지 않았다\(종료 (\S+)\)", r"pq-verify did not write a report (exit \1)"),
    (r"보고서가 " + N + r"바이트로 상한 " + N + r"바이트를 넘는다\(읽지 않음\)", r"the report is \1 bytes, over the limit of \2 bytes (not read)"),
    (r"pq-verify 보고서가 JSON 객체가 아니다", "the pq-verify report is not a JSON object"),
    (r": pq-verify 판 모름", ": pq-verify version unknown"),
    (r"대상 모름", "unknown target"),
    (r"^(.+?)(?=: pq-verify )", r"\1", (1,)),  # identity rule: marks the i-nist target file name as a user value
    (r"검사 " + N + "/" + N, r"checks \1/\2"),
    (r", 범위 완전\(", ", full scope ("),
    (r", 통과 못 한 단계: ", ", stages that did not pass: "),
    (r" \(입력 검사 단계만 실패: FIPS 203 7\.2·7\.3 의 키 검사를 API 안에서 하지 않는다\. 표준은 이 검사를 API 밖에서 해도 되지만 "
     r"그때는 호출자가 반드시 해야 한다\)",
     " (only the input check stages failed: the FIPS 203 7.2 and 7.3 key checks are not done inside the API. The standard allows them "
     "outside the API, but then the caller must do them)"),
    (r", 돌지 못한 검사도 있다: ", ", and some checks could not run: "),
    (r", 돌지 못한 검사: ", ", checks that could not run: "),
    (r", 받는 감사 옵션\((.*?)\)으로 돈 결과가 아니다", r", not the result of an accepted audit option (\1)"),
    (r", 보고서 꼴 (.*?) 이 (\S+) 의 (\S+) 가 아니다", r", report schema \1 is not \3 of \2"),
    (r", 보고서 schema_version (.*?) 의 주 버전이 (\S+) 이 아니다\(이 판의 PQ-Proof 가 읽는 꼴이 아니다\)",
     r", report schema_version \1 does not have major version \2 (not a form this PQ-Proof reads)"),
    (r", DEGRADED RUN\(빠진 엔진·의존 때문에 돌지 않은 검사가 있다\)", ", DEGRADED RUN (some checks did not run for a missing engine or dependency)"),
    (r", 종료 (\S+)\(0 검증됨, 1 문제 있음이 아니다\)", r", exit \1 (not 0 verified or 1 findings)"),
    (r", 보고서가 대상 파일에 묶이지 않았다\(artifact\.bound (\S+)\): 대상을 불러 검사하지 못했다",
     r", the report is not bound to the target file (artifact.bound \1): the target could not be loaded and checked"),
    (r", pq-verify 가 감사한 파일\(sha256 (\S+)\)이 PQ-Proof 가 잰 대상 \(sha256 (\S+)\)과 다르다",
     r", the file pq-verify audited (sha256 \1) differs from the target PQ-Proof measured (sha256 \2)"),
    (r", VERIFIED 지만 PQ-Proof 가 대상 파일의 SHA-256 을 재지 못했다\(일반 파일이 아님\): 보고서가 어느 파일의 것인지 맞춰 볼 수 없다",
     ", VERIFIED, but PQ-Proof could not hash the target (not a regular file): the report cannot be matched to a file"),
    (r", VERIFIED 지만 검사 범위가 완전하지 않다\(", ", VERIFIED, but the check scope is not complete ("),
    (r"범위 칸 없음", "no scope field"),
    (r", CANNOT VERIFY\(pq-verify 가 검증하지 못했다\)", ", CANNOT VERIFY (pq-verify could not verify)"),
    (r", 종료 (\S+) 와 보고서 status (.*?)·verified (\S+) 가 통과나 실패 꼴이 아니다",
     r", exit \1 with report status \2 and verified \3 is neither the pass nor the fail form"),
    (r"KEM 필수 단계 9개 모두 돎", "all 9 required KEM stages ran"),
    (r"돌지 않은 KEM 필수 단계: ", "required KEM stages that did not run: "),
    (r" \(칸이 틀림\)", " (wrong field)"),
    (r" \(돌지 못함\)", " (could not run)"),
    (r"constant-time: 돌지 못함", "constant-time: could not run"),
    (r"PQ_VERIFY=(.*) 가 실행 파일이 아니다\(pq-verify 를 돌리지 못함\)", r"PQ_VERIFY=\1 is not an executable file (pq-verify did not run)", (1,)),
    (r"pq-verify 를 찾지 못했다\(PATH 에 없고 PQ_VERIFY 도 주지 않았다\)\. 따로 만든 가상 환경에 판과 휠 해시를 고정해 설치하고"
     r"\(guide/impl\.md, \.github/requirements/pq-verify\.txt\) PQ_VERIFY 로 가리킨다",
     "pq-verify was not found (not on PATH and no PQ_VERIFY given). Install it in a separate virtual environment with its version and "
     "wheel hashes pinned (guide/impl.md, .github/requirements/pq-verify.txt) and point PQ_VERIFY to it"),
    (r"머리 줄 '# (.*)' 은 (\S+) 의 이름이다\(--param (\S+) 와 다르다: 다른 파라미터의 \.rsp 이거나 --param 이 틀렸다\)",
     r"the header line '# \1' names \2, not --param \3 (the .rsp is for another parameter set, or --param is wrong)", (1,)),
    (r"머리 줄 '# (.*)' 이 아는 이름이 아니다", r"the header line '# \1' is not a known name", (1,)),
    (r"\.rsp 에 머리 줄이 없다", "the .rsp has no header line"),
    (r" 외 " + N + "개", r" and \1 more"),
    # Short phrases shared by several checks: keep them after every longer phrase.
    (r"(?<![\w])범위 밖 " + N, r"out of scope \1"),
    (r"(?<![\w])허용 " + N + r"(?= · |$)", r"allowed \1"),
    (r"(?<![\w])확인 " + N + r"(?= · |$)", r"check \1"),
    (r"^" + N + r"건(?=: |$)", r"\1 found"),
    (r"^해당 없음$", "not applicable"),
    (r"(\S) 그룹 설정(?![\w])", r"\1 group setting"),
    (r" (통과|실패|미판정|해당 없음|검토 필요|확인): ", lambda m: f" {KO_TO_EN[m[1]]}: "),
    (r"\((통과|실패|미판정|해당 없음|검토 필요): ", lambda m: f"({KO_TO_EN[m[1]]}: "),
    (r" 외(?![\w])", " and more"),
]
RULES = [(re.compile(x[0]), x[1], frozenset(x[2]) if len(x) > 2 else frozenset()) for x in _RULE_TABLE]
HANGUL_WORD = re.compile("[ᄀ-ᇿ㄰-㆏가-힣]+")
TOOL_WORDS = frozenset(w for rx, _, _ in RULES for w in HANGUL_WORD.findall(rx.pattern)) | frozenset(
    w for v in STATUS_KO.values() for w in v.split())
PLAIN = re.compile("^[ᄀ-ᇿ㄰-㆏가-힣0-9 ·,]+$")


def _mask(text, keep):
    slots = []
    for v in keep:
        if v in text:
            text = text.replace(v, f"{OPEN}{len(slots)}{CLOSE}")
            slots.append(v)
    return text, slots


def _unmask(text, slots):
    return re.sub(OPEN + r"([0-9]+)" + CLOSE, lambda m: slots[int(m[1])], text)


def _slot(v, slots):
    """규칙이 사용자 값 자리로 받은 무리를 자리표로. 한글이 없으면 그대로 둔다(가릴 것이 없다)."""
    if not v or not HANGUL.search(v):
        return v
    slots.append(_unmask(v, slots))
    return f"{OPEN}{len(slots) - 1}{CLOSE}"


def _apply(rx, repl, users, text, slots):
    if not users:
        return rx.sub(repl, text)

    def one(m):
        g = [m[0]] + [_slot(m[i], slots) if i in users else m[i] for i in range(1, rx.groups + 1)]
        return repl(g) if callable(repl) else re.sub(r"\\([0-9])", lambda t: g[int(t[1])] or "", repl)
    return rx.sub(one, text)


def _translate(text, slots):
    for rx, repl, users in RULES:
        text = _apply(rx, repl, users, text, slots)
    return text


def en(text, keep=()):
    """한국어 도구 글 → 영어. 도구 문구가 하나라도 남으면 None(부르는 쪽은 그 줄을 한국어로 찍는다). keep: keep_values() 결과."""
    if text is None:
        return None
    text = str(text)
    # Some rules are quadratic in text length, so a very long line (values come from the tree) stays in Korean.
    if len(text) > MAX_TEXT:
        return None
    if OPEN in text or CLOSE in text:  # a received file name may contain the mask marks; cannot tell them apart
        return None
    masked, slots = _mask(text, keep)
    kept = list(slots)
    masked = _translate(masked, slots)
    if HANGUL.search(masked):
        return None
    if kept:
        # If a masked value would also be translated as tool text in place, user value and tool text cannot be told apart (a file name can equal a tool phrase), so the whole line stays in Korean.
        bare_slots = []
        bare = _unmask(_translate(text, bare_slots), bare_slots)
        if any(bare.count(v) < text.count(v) for v in kept):
            return None
    return _unmask(masked, slots)


def line(ko_line, en_line):
    """영어 줄을 만들었으면 그것, 못 만들었으면(None) 한국어 줄 전체."""
    return ko_line if en_line is None else en_line


def check_line(c, lang, keep=()):
    """검사 한 줄 '[id] 상태  actual'. 영어로 actual 을 다 옮기지 못하면 상태 낱말까지 한국어로 둔다."""
    ko = f"[{c['id']}] {STATUS_KO.get(c['status'], c['status'])}  {c['actual']}"
    if lang != "en":
        return ko
    act = en(c["actual"], keep)
    return line(ko, None if act is None else f"[{c['id']}] {STATUS_EN.get(c['status'], c['status'])}  {act}")


def receipt_texts(r):
    """증적에서 콘솔이 문구 표로 옮겨 찍는 도구 글: [(어디, 한국어 글)]. 시험과 변이 시험 실행기가 빠짐없이 옮겨지는지 본다."""
    out = [(f"checks[{c.get('id')}].actual", c.get("actual") or "") for c in r.get("checks") or []]
    w = r.get("weakening") or {}
    out += [("weakening.deny", d) for d in w.get("deny") or []]
    out += [("weakening.review", f"{x.get('path')}: {x.get('rule')} {x.get('detail')}") for x in w.get("review") or []]
    out += [("allowlist.warnings", x) for x in (r.get("allowlist") or {}).get("warnings") or []]
    out += [("excluded.notes", x) for x in (r.get("excluded") or {}).get("notes") or []]
    return out


def untranslated(r, extra_values=()):
    """receipt_texts 중 영어로 다 옮기지 못한 것: [(어디, 한국어 글)]. 빈 목록이면 영어 콘솔이 그 증적의 도구 글을 다 옮긴다."""
    keep = keep_values(receipt_values(r) + list(extra_values))
    return [(where, text) for where, text in receipt_texts(r) if en(text, keep) is None]
