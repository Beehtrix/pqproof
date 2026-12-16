# from g1mn/pq-proof 7b7803f (MIT)
# 수정: prove.py에서 순수 함수만(Handshake, parse, control_problem, 상수, connect·serve argv, source_sha256) 가져오고
#       microVM 세션 함수(build_probe·install_probe·verify_probe·listeners·controls·probe_target)는 버렸다.
#       대신 맥(host)과 컨테이너 이름공간(container:<이름>) 두 실행기를 새로 썼다. parse는 cert_sig·cert_key·trust 줄과
#       사슬 줄(chain_sig·chain_key·verified_key)도 읽는다. 하이브리드와 기존 그룹을 함께 제시하는 셋째 접속(both)을 더했다.
#       참조 대조는 프로필의 하이브리드 그룹으로 한다.
"""고정 버전 TLS 탐침(tls_probe)을 돌리고 출력을 읽는다. 양성·음성 대조가 성립할 때만 대상 판정이 유효하다.

하이브리드 그룹 G 는 프로필이 정한다(기본 X25519MLKEM768, cnsa2 는 SecP384r1MLKEM1024).
- 양성 대조: 같은 자리(맥 또는 대상 컨테이너의 네트워크 이름공간)에 띄운 참조 서버(G,X25519)에 G만 제시하면 G로 붙어야 한다.
- 음성 대조: X25519 전용 참조 서버에 G만 제시하면 실패하고, X25519,P-256,P-384를 제시하면 X25519로 붙어야 한다.
  늘 하이브리드라고 답하는 가짜 탐침은 여기서 걸린다.
- 함께 제시 대조: G,X25519,P-256,P-384를 제시하면 양성 참조 서버에서는 G, 기존 그룹을 먼저 고르는 참조 서버 둘
  (X25519,G 와 P-384,G 순서)에서는 X25519와 P-384가 나와야 한다. 서버가 고른 것을 그대로 찍는지 본다.
판정은 탐침 출력의 `key: value` 줄로만 한다. parse()는 `openssl s_client` 출력도 읽어 OpenSSL 3.5로 교차 확인한다.
- 하이브리드: "Negotiated TLS1.3 group: X25519MLKEM768"
- 고전: "Negotiated TLS1.3 group" 줄 없이 "Peer Temp Key: X25519, 253 bits"
- 실패: 경고(alert)와 "Cipher is (NONE)". 그때의 "Negotiated TLS1.3 group NID: 0"은 그룹이 아니다.
신뢰: CA를 주지 않으면 시스템 루트로 검증한다(trust=system, 0.7.0부터 맥도 Go 검증기와 Apple 기본 루트). CA 파일(ca-file)이나 명시적 TOFU(tofu, 더 약함)를 고를 수 있다.
인증서 검증이 실패한 핸드셰이크는 협상을 재지 못한 것이라 거부·고전 협상으로 읽지 않는다(verify_failed).
"""
from __future__ import annotations  # 맥 기본 python3 3.9에서 str | None 주석이 돌게
import hashlib
import ipaddress
import os
import pathlib
import platform
import re
import socket
import subprocess
import time
from dataclasses import asdict, dataclass

PROBE_NAME = "tls_probe"
PROBE_VERSION = "0.8.0"
HERE = pathlib.Path(__file__).resolve().parent.parent
PROBE_SRC = HERE / "probe"
BIN_DIR = pathlib.Path(os.environ.get("PROBE_BIN_DIR") or HERE / "bin")  # build-probe.sh 와 같은 PROBE_BIN_DIR
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
OFFER_HYBRID = "X25519MLKEM768"  # 하이브리드만 아는 클라이언트: 붙으면 ML-KEM으로 협상한 것
# ML-KEM 이전 클라이언트. P-384 는 CNSA 1.0 클라이언트와 브라우저가 보낸다: 빠지면 P-384 를 먼저 고르는 서버를 함께 제시에서,
# CLASSIC=deny 에서 P-384 로 받아 주는 서버를 옛 클라이언트에서 놓친다
OFFER_CLASSICAL = "X25519,P-256,P-384"
NEGATIVE_GROUPS = "X25519"
REFERENCE_POSITIVE = f"{OFFER_HYBRID},X25519"
REF_SERVERS = 4  # references() 가 띄우는 참조 서버 수(ContainerRunner.ref_addr 의 포트 보폭)


def reference_positive(group=OFFER_HYBRID):
    return f"{group},X25519"


def reference_classic_first(group=OFFER_HYBRID, first="X25519"):
    """기존 그룹을 먼저 고르는 참조 서버의 -groups. tls_probe serve 는 순서를 서버 선호로 쓴다(Go 자체는 순서를 보지 않는다, 0.8.0)."""
    return f"{first},{group}"


REFERENCE_CLASSIC_FIRST = reference_classic_first()
TRUST_SYSTEM, TRUST_CA, TRUST_TOFU = "system", "ca-file", "tofu"
# tls_probe 가 검증 실패 error 줄 앞에 붙이는 말. 옛 탐침은 Go 의 기본 낱말을 그대로 찍었다
VERIFY_FAILED = "certificate verification failed: "
_VERIFY_FAILED_RE = re.compile(r"^(?:certificate verification failed: |tls: failed to verify certificate: )")
UNVERIFIED_WHY = "인증서 검증 실패로 재지 못함"


@dataclass(frozen=True)
class Handshake:
    ok: bool
    group: str | None
    protocol: str | None
    error: str | None
    client: str  # tls_probe | openssl
    cert_sig: str | None = None
    cert_key: str | None = None
    trust: str | None = None
    cipher: str | None = None  # 0.5.0 탐침부터(옛 출력·openssl 은 None)
    cert_not_after: str | None = None  # 잎 인증서 만료 시각(RFC 3339 UTC), 국정원 가이드북 초안 G7
    # 0.8.0 탐침부터(KISA 가이드 초안 K14·K22): 서버가 보낸 사슬의 서명 알고리즘·공개키, 검증에 쓰인 사슬의 공개키(잎부터, 쉼표로)
    chain_sig: str | None = None
    chain_key: str | None = None
    verified_key: str | None = None

    @property
    def kind(self):
        """hybrid, classical 또는 failed."""
        if not self.ok:
            return "failed"
        return "hybrid" if self.group in HYBRID_GROUPS else "classical"

    def to_json(self):
        return dict(asdict(self), kind=self.kind)


def verify_failed(h):
    """인증서 검증이 실패해 협상을 재지 못한 핸드셰이크인가. h: Handshake 또는 그 to_json() 사전."""
    if h is None:
        return False
    ok, err = (h.get("ok"), h.get("error")) if isinstance(h, dict) else (h.ok, h.error)
    return not ok and bool(_VERIFY_FAILED_RE.match(err or ""))


def _field(text, name):
    m = re.search(rf"^{name}:[ \t]*(.*?)[ \t]*$", text, re.M)
    return m[1] if m else None


def parse(text):
    """tls_probe connect 출력이나 openssl s_client 출력에서 Handshake."""
    text = str(text)
    result = _field(text, "result")
    if result is not None:
        ok = result == "connected"
        return Handshake(ok=ok, group=_field(text, "group") if ok else None, protocol=_field(text, "protocol") if ok else None,
                         error=None if ok else (_field(text, "error") or "handshake failed"), client="tls_probe",
                         cert_sig=_field(text, "cert_sig") if ok else None, cert_key=_field(text, "cert_key") if ok else None,
                         trust=_field(text, "trust"), cipher=_field(text, "cipher") if ok else None,
                         cert_not_after=_field(text, "cert_not_after") if ok else None,
                         chain_sig=_field(text, "chain_sig") if ok else None, chain_key=_field(text, "chain_key") if ok else None,
                         verified_key=_field(text, "verified_key") if ok else None)
    cipher = re.search(r"^(?:New|Reused), (\S+), Cipher is (\S+)", text, re.M)
    alert = re.search(r"^.*alert.*$", text, re.M | re.I)
    # -verify_return_error 로 끊겨도 s_client 는 ServerHello 에서 고른 "Cipher is ..." 와 그룹을 찍는다. 그래서 검증 실패를 먼저 본다
    verr = re.search(r"^verify error:num=[0-9]+:(.*?)[ \t]*$", text, re.M)
    vcode = re.search(r"^\s*Verify return code: ([1-9][0-9]*) \((.*)\)", text, re.M)
    if verr or vcode or re.search(r"certificate verify failed", text):
        why = verr[1] if verr else vcode[2] if vcode else "certificate verify failed"
        return Handshake(ok=False, group=None, protocol=None, error=VERIFY_FAILED + why, client="openssl")
    if not cipher or cipher[2] == "(NONE)":
        err = alert[0].strip() if alert else "no cipher negotiated"
        return Handshake(ok=False, group=None, protocol=None, error=err, client="openssl")
    group = re.search(r"^Negotiated TLS1\.3 group: (\S+)[ \t]*$", text, re.M)
    if not group:  # classical groups are reported only as the peer's temporary key
        group = re.search(r"^(?:Peer|Server) Temp Key: ([^,\s]+)", text, re.M)
    proto = re.search(r"^\s*Protocol\s*:\s*(\S+)", text, re.M)
    sig = re.search(r"^Peer signature type: (\S+)", text, re.M)
    return Handshake(ok=True, group=group[1] if group else None, protocol=proto[1] if proto else cipher[1],
                     error=None, client="openssl", cert_sig=sig[1] if sig else None, cipher=cipher[2])


def offer_both(group=OFFER_HYBRID):
    """함께 제시: 하이브리드 그룹을 먼저, 그다음 옛 클라이언트 그룹 X25519,P-256,P-384. 서버가 무엇을 고르는지 본다.
    이 목록 밖의 기존 그룹(P-521, 브레인풀 등)을 먼저 고르는 서버는 잡지 못한다."""
    return f"{group},{OFFER_CLASSICAL}"


def control_problem(results, group=OFFER_HYBRID):
    """대조가 성립하지 않는 이유, 성립하면 None. results: {'positive': (Handshake, 원문), 'negative_hybrid': ..., 'negative_classical': ...,
    'positive_both': ..., 'negative_both': ..., 'p384_both': ...}. group: 프로필의 하이브리드 그룹."""
    (pos, pr), (neg, nr), (cls, cr) = results["positive"], results["negative_hybrid"], results["negative_classical"]
    (pb, pbr), (nb, nbr), (p3, p3r) = results["positive_both"], results["negative_both"], results["p384_both"]
    if pos.kind != "hybrid" or pos.group != group:
        return f"양성 대조 실패(참조 서버에서 {group}가 나와야 한다):\n{pr}"
    if neg.kind != "failed":
        return f"음성 대조 실패(하이브리드 전용 클라이언트가 X25519 전용 참조 서버에 붙었다고 함, 이 자리의 탐침 출력은 믿을 수 없다):\n{nr}"
    if cls.kind != "classical" or cls.group != NEGATIVE_GROUPS:
        return f"음성 대조 실패(고전 X25519 핸드셰이크가 나와야 한다):\n{cr}"
    if pb.kind != "hybrid" or pb.group != group:
        return f"함께 제시 양성 대조 실패(참조 서버에서 {group}가 나와야 한다):\n{pbr}"
    if nb.kind != "classical" or nb.group != NEGATIVE_GROUPS:
        return f"함께 제시 음성 대조 실패(기존 그룹을 먼저 고르는 참조 서버에서 X25519가 나와야 한다):\n{nbr}"
    if p3.kind != "classical" or p3.group != "P-384":
        return f"함께 제시 음성 대조 실패(P-384를 먼저 고르는 참조 서버에서 P-384가 나와야 한다):\n{p3r}"
    return None


def target_verdict(hybrid, classical, classic="allow", group=OFFER_HYBRID, both=None):
    """대상 하나의 판정: (통과 여부, 이유 목록). hybrid·classical·both는 Handshake. group: 홀로 제시한 하이브리드 그룹(PROFILE 이 정한다,
    기본 X25519MLKEM768, cnsa2 는 SecP384r1MLKEM1024. 교차 리뷰 X11). both: 하이브리드와 기존 그룹을 함께 제시한 접속(0.8.0 탐침부터,
    그 전 결과는 None). 서버가 거기서 기존 그룹을 고르면 CLASSIC 값과 상관없이 실패다(KISA 가이드 초안 표 35, 의도하지 않은 기존 방식 전환).
    핸드셰이크마다 따로 본다. 검증 실패한 쪽은 재지 못한 것이라 규칙에 대 보지 않고 UNVERIFIED_WHY 이유만 남긴다. 다른 쪽에서 실제로
    잰 실패(하이브리드 전용 제시 거부 등)는 버리지 않는다: 그것만으로 대상이 실패다(only_unverified 가 거짓)."""
    why = []
    if verify_failed(hybrid):
        pass
    elif hybrid.group != group:
        why.append(f"하이브리드 전용 제시에 {group}가 아님({hybrid.group or hybrid.error})")
    elif (hybrid.protocol or "").replace(" ", "").replace("v", "") != "TLS1.3":  # "TLS 1.3"(Go), "TLSv1.3"(OpenSSL)
        why.append(f"프로토콜이 TLS 1.3이 아님({hybrid.protocol})")
    if verify_failed(classical):
        pass
    elif classic == "allow" and classical.kind != "classical":
        why.append(f"옛 클라이언트({OFFER_CLASSICAL}) 접속이 고전 그룹이 아님({classical.group or classical.error})")
    elif classic == "deny" and classical.kind != "failed":
        why.append(f"옛 클라이언트({OFFER_CLASSICAL})가 붙었다({classical.group}), CLASSIC=deny")
    if both is None or verify_failed(both):
        pass
    elif both.ok and not both.group:
        why.append(f"함께 제시({offer_both(group)})에 붙었다는데 협상 그룹 줄이 없음")
    elif both.ok and both.kind == "classical":
        why.append(f"함께 제시({offer_both(group)})에 서버가 기존 그룹을 고름({both.group})")
    elif both.group != group:
        why.append(f"함께 제시({offer_both(group)})에 {group}가 아님({both.group or both.error})")
    # 검증 실패는 서버가 거부한 것도 고전으로 붙은 것도 아니다: 재지 못했다
    why += [f"{UNVERIFIED_WHY}({name}, trust={h.trust or '?'}): {h.error}"
            for name, h in (("하이브리드 전용 제시", hybrid), ("옛 클라이언트", classical), ("함께 제시", both))
            if h is not None and verify_failed(h)]
    return not why, why


def cert_verdict(h, cert_keys):
    """EXPECT=cert 의 이유 목록(통과면 []). h: 하이브리드 전용 제시의 Handshake. 잎 인증서 공개키(cert_key)와 잎 서명 알고리즘
    (cert_sig, 발급 CA 의 키)이 모두 프로필의 PQC 서명이어야 한다. 중간·루트는 증적에 남기기만 하고 판정하지 않는다: 공개 신뢰
    저장소에 PQC 루트가 아직 없다. 검증 실패면 인증서를 재지 못했고, 접속이 실패하면 인증서를 받지 못했으니 이유를 더하지 않는다
    (접속 실패는 target_verdict 가 이미 센다). 이름은 완전 일치로 본다: 접두사로 보면 ML-DSA-65-ECDSA-P256 같은 복합 이름이 통과한다."""
    if verify_failed(h) or not h.ok:
        return []
    why = []
    if h.cert_key not in cert_keys:
        why.append(f"인증서 공개키가 {'·'.join(cert_keys)}가 아님({h.cert_key})")
    if h.cert_sig not in cert_keys:
        why.append(f"잎 인증서 서명 알고리즘(발급 CA 키)이 {'·'.join(cert_keys)}가 아님({h.cert_sig})")
    return why


def only_unverified(item):
    """대상 결과(prove.py tls_runs 의 한 칸)가 통과하지 못한 까닭이 모두 인증서 검증 실패(재지 못함)인가.
    실제로 잰 실패가 하나라도 섞이면 거짓이다(그 대상은 실패)."""
    return not item["ok"] and bool(item["why"]) and all(w.startswith(UNVERIFIED_WHY) for w in item["why"])


def source_sha256(src=PROBE_SRC):
    h = hashlib.sha256()
    for p in sorted(pathlib.Path(src).rglob("*")):
        if p.is_file() and not p.is_symlink():
            h.update(p.relative_to(src).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


# 릴리스 빌드의 tls_probe 해시(교차 리뷰 X47). 릴리스 작업이 같은 실행에서 만든 SHA256SUMS 를 휠·sdist 에 이 이름으로 넣는다. 소스 저장소에는
# 없다(그때 탐침은 '릴리스 해시 없음'). 실행할 때 바이너리 해시가 이 목록과 맞으면 '릴리스 빌드', 다르면 '릴리스 빌드 아님'으로 증적과 b-tls 에 적는다
RELEASE_SUMS = pathlib.Path(__file__).with_name("tls_probe-release.sha256")


def release_sums(path=RELEASE_SUMS):
    """{바이너리 이름: sha256}. 'sha256  이름' 줄(shasum 꼴). 파일이 없으면 {}."""
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError:
        return {}
    out = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})\s+\*?(\S+)", line.strip())
        if m:
            out[m[2].rsplit("/", 1)[-1]] = m[1]
    return out


def provenance(binary, sha, sums=None):
    """탐침 바이너리의 출처 표시: release(릴리스 해시와 같음) · local(다름, 직접 빌드했거나 바뀐 파일) · unchecked(릴리스 해시 목록 없음)."""
    sums = release_sums() if sums is None else sums
    if not sums:
        return "unchecked"
    return "release" if sums.get(pathlib.Path(binary).name) == sha else "local"


PROVENANCE_KO = {"release": "릴리스 빌드(해시 일치)", "local": "릴리스 빌드 아님(직접 빌드했거나 바뀐 바이너리, 사람이 확인)",
                 "unchecked": "릴리스 해시 목록 없음(소스에서 실행)"}


def host_binary():
    """이 맥(또는 리눅스)에서 돌 tls_probe 바이너리 경로."""
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system())
    arch = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "AMD64": "amd64"}.get(platform.machine())
    if not system or not arch:
        raise RuntimeError(f"tls_probe 바이너리가 없는 플랫폼: {platform.system()} {platform.machine()}")
    return BIN_DIR / f"{PROBE_NAME}-{system}-{arch}"


def reported_version(text):
    """'tls_probe 0.6.0 (go1.27.4)'(tls_probe version 출력)에서 판. 못 읽으면 None."""
    m = re.search(r"^tls_probe (\S+)", text or "", re.M)
    return m[1] if m else None


def binary_version(binary, timeout=10):
    """바이너리가 스스로 찍는 판. 실행하지 못하면 None."""
    try:
        r = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return reported_version(r.stdout)


def version_problem(got):
    """탐침 판이 PROBE_VERSION 이 아니면 그 까닭(아니면 None). 0.5.0 탐침은 -ca·-tofu 없는 connect(시스템 신뢰 저장소)를
    사용법 오류로 끝내고, 그 출력을 협상 실패로 읽으면 미판정이어야 할 것이 실패가 된다. PROBE_BIN_DIR·캐시의 바이너리는
    도구를 올려도 그대로 남는다. 0.6.0 탐침은 맥에서 검증을 OS에 맡겨 기계마다 결과가 달랐다."""
    if got == PROBE_VERSION:
        return None
    return (f"tls_probe 바이너리 판이 {got or '알 수 없음'}인데 이 도구는 {PROBE_VERSION} 이 필요하다. 다시 빌드하거나"
            f"(pqproof build-probe, 소스에서는 bash build-probe.sh) 같은 판 릴리스 바이너리로 PROBE_BIN_DIR 을 바꾼다")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def connect_args(target, groups, ca=None, tofu=None, servername="localhost", wait="10s"):
    """ca·tofu 둘 다 없으면 시스템 신뢰 저장소로 검증한다."""
    trust = [f"-ca={ca}"] if ca else [f"-tofu={tofu}"] if tofu else []
    return ["connect", f"-groups={groups}", *trust, f"-servername={servername}", f"-wait={wait}", target]


def serve_args(addr, groups, cert, key):
    return ["serve", f"-addr={addr}", f"-groups={groups}", f"-cert={cert}", f"-key={key}"]


class HostRunner:
    """맥에서 바로 돈다. TLS 폴더(tls_dir)는 그대로 경로를 쓴다."""
    via = "host"

    def __init__(self, tls_dir, binary=None, log=None):
        self.tls_dir, self.binary = str(tls_dir), str(binary or host_binary())
        self.log = log if log is not None else []
        self.servers = []

    def path(self, *parts):
        return os.path.join(self.tls_dir, *parts)

    def argv(self, args):
        return [self.binary, *args]

    def run(self, args, timeout=60):
        argv = self.argv(args)
        t = time.time()
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
            out = (r.returncode, r.stdout, r.stderr)
        except subprocess.TimeoutExpired as e:
            out = (None, e.stdout or "", f"timeout after {timeout}s")
        self.log.append({"argv": argv, "exit_code": out[0], "stdout": out[1], "stderr": out[2], "t": t})
        return out

    def ref_addr(self):
        return f"127.0.0.1:{free_port()}"

    def start(self, args):
        argv = self.argv(args)
        p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        self.servers.append(p)
        self.log.append({"argv": argv, "exit_code": None, "stdout": "", "stderr": "(background)", "t": time.time()})
        return p

    def stop(self):
        for p in self.servers:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        self.servers = []


class ContainerRunner(HostRunner):
    """대상 컨테이너의 네트워크 이름공간(--network container:<이름>)에서 분리 컨테이너로 돈다. 대상 컨테이너에는 파일을
    넣지 않는다. 이미지는 대상 컨테이너가 쓰는 이미지(이미 맥에 있다, 내려받기 없음)이고 진입점만 정적 바이너리로 바꾼다."""
    via = "container"

    def __init__(self, tls_dir, container, docker="docker", log=None, inspect=None):
        super().__init__(tls_dir, binary="/p/tls_probe", log=log)
        self.container, self.docker = container, docker
        info = inspect or self._inspect()
        self.image, self.arch = info["image"], info["arch"]
        self.names, self.n = [], 0

    def _inspect(self):
        image = subprocess.run([self.docker, "inspect", "-f", "{{.Image}}", self.container], capture_output=True, text=True,
                               timeout=30)
        if image.returncode != 0:
            raise RuntimeError(f"docker inspect {self.container} 실패: {image.stderr.strip()}")
        img = image.stdout.strip()
        arch = subprocess.run([self.docker, "image", "inspect", "-f", "{{.Architecture}}", img], capture_output=True,
                              text=True, timeout=30).stdout.strip()
        return {"image": img, "arch": {"aarch64": "arm64", "x86_64": "amd64"}.get(arch, arch)}

    def path(self, *parts):
        return "/t/" + "/".join(parts)

    def _docker(self, extra, args):
        # --pull=never: 이미지가 맥에 없으면 내려받지 말고 실패한다(오프라인 보장).
        # SSL_CERT_FILE·SSL_CERT_DIR 을 비운다: 리눅스의 Go crypto/x509 는 이 둘을 읽고(빈 값이면 기본 경로), 이미지는 검사받는
        # 고친 트리로 만들어지므로 ENV 로 자기 CA 를 '시스템' 신뢰로 고를 수 있다. 이미지 안의 기본 경로 파일은 막지 못한다(DESIGN.md)
        return [self.docker, "run", *extra, "--network", f"container:{self.container}", "--user", "0:0", "--pull=never",
                "-e", "SSL_CERT_FILE=", "-e", "SSL_CERT_DIR=", "-v", f"{BIN_DIR}:/b:ro", "-v", f"{self.tls_dir}:/t",
                "--entrypoint", f"/b/{PROBE_NAME}-linux-{self.arch}", self.image, *args]

    def argv(self, args):
        return self._docker(["--rm"], args)

    def ref_addr(self):
        self.n += 1
        return f"127.0.0.1:{44300 + (os.getpid() % 500) * REF_SERVERS + self.n}"

    def start(self, args):
        name = f"pqcproof-ref-{os.getpid()}-{len(self.names) + 1}"
        argv = self._docker(["-d", "--name", name], args)
        r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        self.names.append(name)
        self.log.append({"argv": argv, "exit_code": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "t": time.time()})
        return name

    def stop(self):
        for name in self.names:  # 이 실행이 띄운 pqcproof-ref-* 컨테이너만 내린다
            argv = [self.docker, "rm", "-f", name]
            r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            self.log.append({"argv": argv, "exit_code": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "t": time.time()})
        self.names = []


def references(runner, cert_runner, group=OFFER_HYBRID):
    """참조 서버 넷(양성: G+X25519, 음성: X25519 전용, 기존 그룹 먼저: X25519+G 와 P-384+G)을 띄우고 대조 여섯 번을 돌린다.
    group(G): 프로필의 하이브리드 그룹, 대상에 제시하는 것과 같다. cert_runner는 맥에서 인증서를 만드는 HostRunner
    (컨테이너 모드여도 인증서는 맥에서 만든다). 반환: (results, problem, addrs)"""
    os.makedirs(os.path.join(runner.tls_dir, "ref"), exist_ok=True)
    rc, out, err = cert_runner.run(["cert", "-hosts=localhost,127.0.0.1", os.path.join(runner.tls_dir, "ref")])
    if rc != 0:
        return None, f"참조 인증서를 못 만듦: {err.strip()}", {}
    ca, cert, key = runner.path("ref", "ca.pem"), runner.path("ref", "cert.pem"), runner.path("ref", "key.pem")
    addrs = []
    while len(addrs) < REF_SERVERS:
        a = runner.ref_addr()
        if a not in addrs:
            addrs.append(a)
    pos, neg, first, p384 = addrs
    runner.start(serve_args(pos, reference_positive(group), cert, key))
    runner.start(serve_args(neg, NEGATIVE_GROUPS, cert, key))
    runner.start(serve_args(first, reference_classic_first(group), cert, key))
    runner.start(serve_args(p384, reference_classic_first(group, "P-384"), cert, key))
    results = {}
    for name, addr, groups in (("positive", pos, group), ("negative_hybrid", neg, group),
                               ("negative_classical", neg, OFFER_CLASSICAL), ("positive_both", pos, offer_both(group)),
                               ("negative_both", first, offer_both(group)), ("p384_both", p384, offer_both(group))):
        rc, out, err = runner.run(connect_args(addr, groups, ca=ca))
        results[name] = (parse(out), out + err)
    return results, control_problem(results, group), {"positive": pos, "negative": neg, "classic_first": first, "p384_first": p384}


def probe_target(runner, target, servername="localhost", ca=None, label="t", hybrid_group=OFFER_HYBRID, tofu=False):
    """대상 하나에 하이브리드 전용·옛 클라이언트·함께 제시 세 번 접속. ca가 있으면 그 CA로, tofu(명시적으로 고를 때만)면 처음 받은 사슬의
    마지막 인증서를 믿고 다시 검증, 둘 다 아니면 시스템 신뢰 저장소로 검증한다."""
    out = {}
    for name, groups in (("hybrid", hybrid_group), ("classical", OFFER_CLASSICAL), ("both", offer_both(hybrid_group))):
        tofu_path = runner.path(f"{label}-{name}-tofu-ca.pem") if tofu and not ca else None
        rc, so, se = runner.run(connect_args(target, groups, ca=ca, tofu=tofu_path, servername=servername))
        out[name] = (parse(so), so + se, rc)
    return out


def openssl_cross_check(openssl, target, servername, ca, group=OFFER_HYBRID, timeout=20):
    """OpenSSL 3.5 s_client로 같은 대상에 하이브리드만 제시(맥 모드에서만). ca가 없으면 OpenSSL 기본 신뢰 경로로 검증한다.
    s_client 는 검증이 실패해도 기본으로 핸드셰이크를 이어 가고 이름도 보지 않으므로 -verify_return_error 와 이름 검사를 늘 붙인다.
    반환: (Handshake, argv, 원문)"""
    argv = [openssl, "s_client", "-connect", target, "-servername", servername, "-groups", group, "-tls1_3"]
    if ca:  # -partial_chain: Go 는 RootCAs 의 어느 인증서든 신뢰 앵커로 본다(#tofu 앵커는 대개 자체 서명이 아닌 잎 인증서다)
        argv += ["-CAfile", ca, "-partial_chain"]
    argv += ["-verify_return_error", "-verify_ip" if _is_ip(servername) else "-verify_hostname", servername]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        raw = r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        raw = "timeout"
    return parse(raw), argv, raw


def _is_ip(name):
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False
