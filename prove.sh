#!/bin/bash
# prove.sh: PQC 전환 검증 한 명령. 원본과 고친 판을 받아 (a) CBOM (b) TLS (c) 공개키 집계 (d) 검증 증적을 낸다(설계 DESIGN.md).
#   bash prove.sh <원본 폴더|zip> <고친 폴더|zip>
#   bash prove.sh --selftest          examples/·orders-edge 스냅숏·참조 TLS 서버로 S1~S10(오프라인, 20초~1분)
#   bash prove.sh --verify <출력 폴더>  검증 증적 다시 확인(스키마·receipt_id·산출물 해시·in/ 트리·HTML)
#   bash prove.sh --check <폴더|zip>    한 트리의 지금 상태만 판정(원본 없음: 전환 뒤 회귀 방지·정기 점검). 두 트리 대조 검사는 해당 없음
#   bash prove.sh --inventory <폴더|zip>  판정 없이 CBOM·계열별 고전 줄·PQC 이름 줄을 센다(첫 현황 조사). inventory.json
#   bash prove.sh --impl prompt [--param 이름 ...] [-o 파일]   구현 검증(KpqC): 하네스가 답할 문제지(JSON)를 쓴다
#   bash prove.sh --impl judge <답안.json|kat.rsp> [--param 이름]   답안을 참조판 KAT 와 대조해 증적 폴더를 쓴다(구현은 실행하지 않음,
#                          받아 줄 판은 PROFILE=kpqc 의 impl_accept, 기본 최신판. 옛 판·알려진 변형 일치는 검토 필요. 공인 시험 아님)
#   bash prove.sh --impl judge [답안] --pq-verify "--audit-kem <라이브러리> ML-KEM-768"   사용자가 따로 설치한 pq-verify 로 NIST PQC
#                          구현 감사도 해서 같은 증적에 담는다(i-nist). 대상 라이브러리를 실행하는 것은 pq-verify 다(믿지 못할 것은 컨테이너·VM)
#   bash prove.sh --unit [이름]        단위 시험(tests/, 표준 라이브러리 unittest). 'n 통과 · m 건너뜀 · k 실패'로 센다
#   bash prove.sh sarif <출력 폴더> [-o 파일] [--uri-prefix 경로/]   검증 증적을 SARIF 2.1.0 으로(GitHub code scanning)
#   bash prove.sh --version            도구 버전, 규칙 묶음 이름, 증적 형식(버전은 src/pqproof/__init__.py 한 곳)
#   --lang en | ko                     판정 명령(두 트리·--check·--inventory·--impl)의 화면 글 언어. 이 옵션이 PQPROOF_LANG 과 로캘보다
#                          이긴다(아래 PQPROOF_LANG). 화면 글만 바뀐다: 결과 폴더(receipt.json·receipt_id 포함)는 언어와 상관없이 같은 바이트다.
#                          sarif 에서는 SARIF 글의 언어다(sarif 앞뒤 어디에 두어도 된다). --verify·--unit·--selftest·--version 은 읽지 않는다
# 건너뛴 시험은 통과로 세지 않는다. STRICT=1 이면 --unit·--selftest 에서 건너뛴 것이 하나라도 있을 때 실패(종료 1)로 끝난다(CI 가 쓴다)
# 환경 변수(모두 선택):
#   OUT=<출력 폴더>        기본: 원본이 <W>/orig 이고 <W>/evidence 가 있으면 <W>/evidence/proof-YYYYMMDD-HHMMSS, 아니면
#                          ./proof-out-YYYYMMDD-HHMMSS(같은 이름이 있으면 -2, -3). OUT 으로 준 폴더가 이미 있으면 멈춘다.
#                          검사할 트리 안에는 두지 않는다: 기본 자리가 트리 안이면 가장 바깥 트리의 부모에, OUT 이 트리 안이면 멈춘다
#   TLS_TARGETS="127.0.0.1:8443@localhost#/abs/ca.pem api.example:443 127.0.0.1:9443#tofu"   띄운 고친 판의 TLS 주소.
#                          하이브리드 전용·옛 클라이언트·함께 제시(하이브리드 먼저, X25519,P-256,P-384 뒤) 세 번 붙는다. 함께 제시에 서버가 기존 그룹을 고르면 실패
#                          인증서는 늘 검증한다: #/CA.pem 이면 그 CA, 없으면 시스템 신뢰 저장소와 호스트 이름. 처음 본 인증서를
#                          믿는 방식은 더 약해서 #tofu 를 붙일 때만 쓴다(guide/configuration.md#tls-targets)
#   TLS_TARGETS_ORIG=...   원본 스택 주소(기준선. 판정에 쓰지 않지만 재다가 도구 오류가 나면 b-tls 미판정)
#   TLS_VIA=host | container:<컨테이너 이름>   container면 그 컨테이너 네트워크 이름공간에서 잰다(공개 안 된 내부 포트용)
#   CLASSIC=allow | deny   옛 클라이언트(X25519,P-256,P-384) 기대값. 기본 allow, PQC 단독(옛 클라이언트 거부)을 요구하면 deny
#   EXPECT=kem,sig         고친 판에 있어야 할 것(kem ML-KEM-768, sig ML-DSA-65, tls 하이브리드 TLS, cert ML-DSA-65 TLS 인증서, none)
#   SCOPE=all | kex        all(기본): 모든 고전 공개키가 막는 위치. kex: 키 교환만(서명·암호화는 '범위 밖'으로 표에만)
#   RESIDUE=<residue.sh>   서비스에 맞춘 residue.sh(SITE 규칙 포함). 기본: scan/residue.sh 일반판
#   EXTRA_EV="파일 ..."    검증 증적 묶음에 같이 넣을 다른 증거 파일(시험 로그 등)
#   OPENSSL=<openssl 3.5+> cbom-scan·교차 확인용. 기본: 찾은 것 중 3.5 이상, 없으면 처음 찾은 것
#   CBOM_SCAN=<cbom-scan.sh>   기본: scan/cbom-scan.sh
#   ALLOW=<unconverted.json>|none   허용 목록(where '파일:시작-끝'·why·kind, 선택 reviewed_by·reviewed_at). 그 줄의 고전은 사유와 함께
#                          '허용'으로 세고, 목록 밖 고전·없는 파일·범위 밖 줄은 허용하지 않는다(guide/allowlist.md, 예시 examples/allowlist/). 비우면 원본이 <W>/orig 일 때 <W>/notes/ 에서 찾는다
#   SYSTEMS=<systems.json>  경로 글롭·TLS 주소를 정보시스템 이름으로 묶는다({"systems": [{"name", "paths", "tls", "owner", "plan"}]}).
#                          CBOM 행·CycloneDX·허용 목록 항목·TLS 대상에 시스템 칸, 증적에 시스템별 집계 표. 판정은 바뀌지 않는다(guide/systems.md)
#   EXCLUDE="data/** *.db *.log"|none   검사에서 뺄 실행 데이터 글롭(앱 폴더 기준). 코드·설정·빌드 파일은 걸려도 뺀다고 치지 않는다
#   RECON=<recon.json>|none   DATA_DIR·앱 루트를 읽어 앱 폴더 안 데이터 폴더를 뺀다. 비우면 <W>/notes/recon.json
#   EV_NAME=<파일 이름>    deck.json·evidence-fragment.json 의 ev(이 실행의 화면 출력을 남긴 파일 이름). 비우면 <출력 폴더 이름>.txt
#   REQUIRE_REVIEW=1       허용 목록 항목(또는 목록 맨 위)에 reviewed_by·reviewed_at(사람 확인)이 없거나, 고친 판에서 고전 줄을 하나도
#                          덮지 않는 항목(안 쓰인 항목)이 있으면 실패(r-allow). 기본 0: 통과는 그대로 두고 판정 옆에 '허용 n건 사람 확인 전 ·
#                          허용 범위 쓰기 경로 n곳 검토 필요 · 안 쓰인 항목 n건'을 적는다. 맨 위 칸은 실행이 찍어 주는 reviewed_digest 가
#                          지금 목록과 맞을 때만 센다(확인 뒤 더하거나 고친 항목은 확인 전으로 돌아간다). 실무 검토에서는 1을 권한다
# 시험·예제 경로는 scan/test-paths.ere 한 곳에 있다(두 스캐너가 같이 쓴다). 그 경로의 고전 줄은 판정에 안 넣고 따로 센다
#   PROBE_BIN_DIR=<폴더>   tls_probe 바이너리 폴더. 기본 bin/(build-probe.sh가 만든다)
#   FAIL_ON_REVIEW=1       판정이 통과여도 검토 필요인 검사가 있으면 종료 코드 5(판정은 그대로). CI 에서 사람이 보게 할 때
#   REQUIRE_RESOLVED=1     열지 못한 키 자료(암호화된 PKCS#8·못 연 키스토어)와 알고리즘을 못 읽은 공개키 API 가 남으면 a-cbom 실패
#   EXPECT_FROM=names | api   c-expect 를 이름 줄(기본)로 셀지, PQC API 호출 위치(JCA·Node, Go 는 크기가 없어 못 셈)로 셀지. api 면 상수만 남긴 판이 실패한다
#   REVIEW_MAX_AGE_DAYS=N  허용 목록의 reviewed_at 이 N일보다 오래되면 사람 확인 전으로 센다
#   MAX_FILE_MIB=N         scan.py·약화·허용 검사가 읽는 파일 크기 한도(기본 1). 넘은 코드·설정 파일은 a-input 검토 필요로 적는다
#   PQ_VERIFY=<pq-verify>  --impl judge --pq-verify 가 부를 pq-verify 실행 파일. 비우면 PATH 의 pq-verify. 없으면 i-nist 는 미판정
#   PQ_VERIFY_TIMEOUT=N    pq-verify 감사 한 번의 시간 한도(초, 기본 1800). 넘으면 프로세스 묶음째 멈추고 i-nist 는 미판정
#   PQPROOF_LANG=en | ko   판정 명령의 화면 글 언어. --lang 을 주면 그것이 이긴다. 둘 다 없으면 로캘(LC_ALL·LC_MESSAGES·LANG 중 처음
#                          값)을 본다: 언어 코드가 ko 이거나(대소문자 무시, ko_KR·ko-KR) C·C.UTF-8·POSIX 이거나 비었으면 ko, 그 밖(en_US.UTF-8 등)은 en. 결과 폴더는 바뀌지 않는다
#   PROFILE=nist-cat3 | cnsa2 | kpqc | chain   알고리즘 프로필(scan/profiles.json). 기본 nist-cat3: c-expect 가 ML-KEM-768·1024, ML-DSA-65·87 을 센다.
#                          cnsa2 는 ML-KEM-1024·ML-DSA-87 만 세고 b-tls 가 SecP384r1MLKEM1024 를 홀로 제시한다. kpqc 는 국내 KpqC 도 센다.
#                          chain 은 블록체인 지갑용: sig 에 FN-DSA-1024(FIPS 206 은 아직 나오지 않음)와 SP 800-208 LMS·XMSS·XMSS^MT 파라미터 세트 이름도 센다
# 출력 폴더의 deck.json 은 발표 자료·대시보드용 요약이다(receipt.json에서 결정적으로 만든다)
# 진행: 단계마다 stderr 에 'pqproof: [n/6] ...' 줄과 걸린 시간을 찍는다. 맨 앞 줄은 적용 설정이고, 설정 이름 오타(REQUIRE_REVEIW 등)와
#   모르는 PQPROOF_ 이름은 경고한다. 설정 설명(영어): guide/configuration.md
# 종료: 0 통과 · 1 실패 · 2 사용법·입력 오류 · 3 미판정(TLS 신호가 있는데 TLS_TARGETS 없음, 대조 실패, --inventory 의 CBOM 스캔 실패 등) · 4 도구 오류(예상 못 한 예외)
#       · 5 통과지만 검토 필요(FAIL_ON_REVIEW=1 일 때만)
# 작업 폴더 꼴(선택): <W>/orig(원본) · <W>/repo(고친 판) · <W>/notes/unconverted.json(허용 목록) · <W>/notes/recon.json · <W>/evidence/
#   W=<작업 폴더>; ALLOW=$W/notes/unconverted.json EXCLUDE='data/** *.db *.sqlite3 *.log' bash prove.sh $W/orig $W/repo
# 오프라인: 인터넷·종량제 API·서버를 쓰지 않는다. 받은 소스의 코드는 실행하지 않는다. 지우는 명령 없음. bash 3.2 호환.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
command -v "$PY" >/dev/null || { echo "prove.sh: python3 없음" >&2; exit 2; }
# --lang may appear anywhere: strip it here and pass it to prove.py, which checks the value.
# After `sarif`, --lang belongs to sarif.py (the SARIF text language); one given before `sarif` is forwarded to it as well.
LANGOPT=()
if [ "${1:-}" != sarif ]; then
  ARGS=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --lang) [ $# -ge 2 ] || { echo "prove.sh: --lang 뒤에 en 또는 ko 를 준다 (--lang needs en or ko)" >&2; exit 2; }
        LANGOPT=(--lang "$2"); shift 2;;
      --lang=*) LANGOPT=("$1"); shift;;
      *) ARGS+=("$1"); shift;;
    esac
  done
  set -- ${ARGS[@]+"${ARGS[@]}"}
fi
case "${1:-}" in
  --verify) [ -n "${2:-}" ] || { echo "사용: prove.sh --verify <출력 폴더>" >&2; exit 2; }
    exec "$PY" -I -B "$HERE/pqlite/receipt.py" verify "$2";;
  --unit) exec "$PY" -I -B "$HERE/tests/run_unit.py" ${2:+"$2"};;
  --selftest) exec "$PY" -I -B "$HERE/prove.py" --selftest;;
  --check|--inventory) [ -n "${2:-}" ] && [ $# -eq 2 ] || { echo "사용: prove.sh $1 <폴더|zip>" >&2; exit 2; }
    exec "$PY" -I -B "$HERE/prove.py" ${LANGOPT[@]+"${LANGOPT[@]}"} "$1" "$2";;
  --impl) shift; exec "$PY" -I -B "$HERE/prove.py" ${LANGOPT[@]+"${LANGOPT[@]}"} --impl "$@";;
  --version|-V) exec "$PY" -I -B "$HERE/pqlite/version.py";;
  sarif) shift
    for s in "$HERE/src/pqproof/sarif.py" "$HERE/../sarif.py"; do [ -f "$s" ] && exec "$PY" -I -B "$s" "$@" ${LANGOPT[@]+"${LANGOPT[@]}"}; done
    echo "prove.sh: sarif.py 없음(src/pqproof/sarif.py)" >&2; exit 2;;
  -h|--help|"") awk 'NR>1 && /^#/ {print; next} NR>1 {exit}' "$0"; exit 2;;
esac
[ $# -eq 2 ] || { echo "사용: bash prove.sh <원본 폴더|zip> <고친 폴더|zip>  (자세히: prove.sh --help)" >&2; exit 2; }
BIN=${PROBE_BIN_DIR:-$HERE/bin}
if ! ls "$BIN"/tls_probe-* >/dev/null 2>&1 && [ -n "${TLS_TARGETS:-}${TLS_TARGETS_ORIG:-}" ]; then
  echo "prove.sh: tls_probe 바이너리 없음($BIN). 먼저: bash $HERE/build-probe.sh" >&2; exit 2
fi
exec "$PY" -I -B "$HERE/prove.py" ${LANGOPT[@]+"${LANGOPT[@]}"} "$@"
