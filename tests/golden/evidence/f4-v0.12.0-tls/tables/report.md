<!-- prove.sh가 만든 표. 고친 판 트리 sha256 a1f64d05e336cba72e3fd417b437d10cbc76eb5d6827f540c74ad55d3a499fb0. receipt_id는 같은 폴더 receipt.json. -->

명령: `EXPECT=kem,sig TLS_TARGETS=… bash prove.sh classic pqc` · 판정 **통과**

판정 근거: pqproof 0.12.0 · 규칙 묶음 11 (sha256 `bf442ea03d7811d9`) · 증적 형식 4

검사 결과

| # | 검사 | 도구 | 기대 | 실제 |
|---|---|---|---|---|
| V1 | 입력 확인(같은 서비스의 전·후, 원본에서 전환 대상을 찾음) | `입력 트리 해시·대조` | 공통 파일 50% 이상, 원본 막는 위치·공개키 code·TLS 실측 중 하나 이상, 검사 밖을 가리키는 링크, 코드 파일이 든 건너뛴 폴더, 크기 한도를 넘은 코드 파일 없음 | 통과: 공통 파일 6/6 · 원본 막는 위치 13 · 원본 공개키 code 17 · TLS 실측 대상 1 |
| V2 | 고친 판 CBOM에 막는 위치 0 | `(a) cbom-scan.sh + scan.py` | 막는 위치 0, cbom-scan 정상 종료 | 통과: 막는 위치 0곳(원본 13) · 허용 0 · 주석·테스트 0 · 확인 0 |
| V3 | TLS 약화 수정 없음 | `(b) verify.weakening` | deny 0 | 통과: deny 0 · 본 파일 5 |
| V4 | TLS 하이브리드 협상·옛 클라이언트 | `(b) tls_probe connect + openssl s_client` | 대조 성립, 하이브리드 전용 제시 → X25519MLKEM768(TLS 1.3), 옛 클라이언트 접속 | 통과: 127.0.0.1:18473@localhost X25519MLKEM768 / 옛 클라이언트 X25519 · 잰 대상 1개, 고친 판 TLS 서버 신호 0곳(신호마다 대상이 있는지 사람이 확인) · tls_probe 릴리스 해시 목록 없음(소스에서 실행) |
| V5 | 고전 공개키 9계열 code 0, 보안레벨 3 미만 PQC 0, 레거시 쓰기 0 | `(c) residue.sh 공개키 9계열` | 모두 0(허용 목록·하이브리드 결합 줄은 사유와 함께 뺀다) | 통과: 공개키 code 0(원본 17) · 보안레벨 3 미만 0 · 레거시 쓰기 0 |
| V6 | EXPECT PQC 사용 | `(c) residue.sh EXPECT` | EXPECT=kem,sig 마다 1줄 이상(tls·cert는 b-tls 통과), 프로필 nist-cat3 | 통과: E-MLKEM768 2 + E-MLKEM1024 0 = 2 · E-MLDSA65 2 + E-MLDSA87 0 + E-SLHDSA 0 = 2 |
| V7 | 검증 생략 흔적(검토 등급, 실패 아님) | `(b) verify.review` | 0 또는 줄마다 사유 | 통과: 0건 |
| V8 | 허용 항목 사람 확인(검토 등급, REQUIRE_REVIEW=1이면 실패) | `허용 목록 reviewed_by·reviewed_at·reviewed_digest` | 허용 항목마다 reviewed_by·reviewed_at(목록 맨 위 칸은 reviewed_digest 도), 고친 판에서 안 쓰인 항목 0, 만료된 항목 0, 이름 규칙으로만 허용한 줄 0(아니면 검토 필요, 실패 아님) | 해당 없음: 허용 목록 없음 |

전환 뒤 남은 항목(허용·검토 필요·확인)

| 남은 고전 항목 | 위치 | 남은 이유 | 할 일 |
|---|---|---|---|
| 없음(허용·검토 필요·확인 행 0) |  |  |  |

TLS 대상별 실측

| # | 대상 | 기대 | 실제 협상(출력 원문) |
|---|---|---|---|
| 1 | `127.0.0.1:18473` (localhost) | X25519MLKEM768(TLS 1.3), 옛 클라이언트 고전 그룹 허용 | `group: X25519MLKEM768` `protocol: TLS 1.3` `cert_key: ECDSA-P-256`, OpenSSL 3.5 `Negotiated TLS1.3 group: X25519MLKEM768`; 옛 클라이언트(X25519,P-256) `X25519` |

이 도구는 기능·성능을 재지 않는다. 앱 기능 시험과 성능 측정은 따로 한다. 다시 확인: `bash prove.sh --verify <출력 폴더>`(트리·zip sha256과 receipt_id를 다시 계산).
