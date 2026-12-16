PQ-Proof 0.12.0 result folder. Verdict: pass
판정: 통과 · 증적 해시(receipt_id): 819c2c127701e6a445c4865cc70ae4595207329655a61569cec62ebcd9de6a54

Open first / 먼저 볼 것
  receipt.html          the verification evidence as one page (사람이 볼 것)
  receipt.json          the verification evidence for programs (기계가 읽을 것, schema: https://github.com/g1mn/pqproof/blob/v0.12.0/schemas/receipt-v4.schema.json)
  tables/report.md      a summary to paste into a document (문서에 붙일 표)
  tables/cbom-fixed.csv every cryptographic location in the fixed tree with its status
  tables/cbom-*.cdx.json the same CBOM rows as CycloneDX 1.6, for tools that read that format

Checks / 검사 (status: a-input pass, a-cbom pass, b-weakening pass, b-tls pass, c-classic pass, c-expect pass, r-review pass, r-allow na)
  a-input      the two trees look like the same service before and after, and the original has something to migrate
  a-cbom       the converted tree's CBOM has no blocking classical location
  b-weakening  the change did not weaken a TLS setting
  b-tls        a live server negotiates the hybrid group (only with TLS_TARGETS)
  c-classic    no classical public-key code left without a reason, no weak PQC, no legacy write
  c-expect     the expected ML-KEM and ML-DSA (or profile) use is present
  r-review     no signature or certificate verification call was removed
  r-allow      every allowlist entry in use was reviewed by a person
  Only 'pass' counts as passed. Not applicable and undecided are not passes; 'review' keeps the verdict and is listed for a person.
  검사 줄은 한국어다: 통과 pass, 실패 fail, 해당 없음 not applicable, 검토 필요 review, 미판정 undecided.

Check again / 다시 확인
  bash prove.sh --verify /work/proof-out
  Adding, removing or editing any file in this folder makes the check fail (README.txt included).
  폴더 안 파일을 더하거나 지우거나 고치면 다시 확인이 실패한다.

Before sharing / 넘기기 전에
  artifacts/ holds the raw scanner output with source lines, and in/ holds unpacked zip inputs.
  Paths on this machine are recorded in receipt.json. See https://github.com/g1mn/pqproof/blob/v0.12.0/guide/outputs.md before handing the folder over.
  artifacts/ 에는 소스 줄이 든 스캐너 원문이, in/ 에는 푼 zip 입력이 있다. 넘기기 전에 확인한다.
  What PQ-Proof does not check: https://github.com/g1mn/pqproof/blob/v0.12.0/DESIGN.md#limits
