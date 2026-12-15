"""Unit test runner that reports skipped tests apart from passed ones."""
import os
import sys
import unittest


def known_gaps(here):
    """불러온 시험 모듈(tests/ 바로 아래)의 KNOWN_GAPS 를 모은다: {항목 번호: 설명}."""
    gaps = {}
    for mod in list(sys.modules.values()):
        g = getattr(mod, "KNOWN_GAPS", None)
        f = getattr(mod, "__file__", None) or ""
        if isinstance(g, dict) and f and os.path.dirname(os.path.abspath(f)) == here:
            gaps.update(g)
    return gaps


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    loader = unittest.TestLoader()
    if argv:
        loader.testNamePatterns = [p if "*" in p else f"*{p}*" for p in argv]
    suite = loader.discover(here, pattern="test_*.py", top_level_dir=here)
    res = unittest.TextTestRunner(verbosity=1).run(suite)
    failed = len(res.failures) + len(res.errors) + len(getattr(res, "unexpectedSuccesses", []))
    skipped = len(res.skipped) + len(res.expectedFailures)
    passed = res.testsRun - failed - skipped
    strict = os.environ.get("STRICT") == "1"
    print(f"unit: {passed} 통과 · {skipped} 건너뜀 · {failed} 실패 (건너뛴 시험은 통과로 세지 않는다)")
    for test, why in res.skipped:
        print(f"  SKIP {test.id()}: {why}")
    if any("tls_probe" in why for _, why in res.skipped):
        print("  건너뛴 TLS 시험을 돌리려면 tls_probe 를 만든다: bash build-probe.sh 또는 pqproof build-probe(Go 1.27 이상, 인터넷 없음)")
    gaps = known_gaps(here)
    if gaps:
        print(f"알려진 실패 {len(gaps)}건은 지금 동작대로 고정했다(고치면 그 시험이 실패하니 기대값을 뒤집는다): {' '.join(sorted(gaps))}")
    if skipped and strict:
        print("STRICT=1: 건너뛴 시험이 있어 실패로 끝낸다")
    if res.testsRun == 0:
        print("시험을 하나도 찾지 못했다")
        return 1
    return 0 if failed == 0 and not (strict and skipped) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
