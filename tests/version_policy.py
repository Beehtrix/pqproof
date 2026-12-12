#!/usr/bin/env python3
# version_policy.py: 버전 정책(DESIGN.md 'Versioning and maintenance')을 기계로 확인한다. CI·release.yml·tests/test_versioning.py 가 쓴다.
# 정책: Semantic Versioning. 판정이 바뀔 수 있는 변경(규칙 묶음 verdict_impact yes, golden 판정·검사·숫자 이동)은 0.x 동안 MINOR,
#   1.0 부터 MAJOR 로 올린다. 새 명령·옵션은 MINOR. 그 밖 고침은 PATCH. 그래서 판정이 바뀌는 릴리스는 PATCH 일 수 없다.
#   python3 -I tests/version_policy.py                지금 트리: ruleset.json 기록, CHANGELOG 판정 영향 줄, 판정 영향 있는 묶음의 첫 버전
#   python3 -I tests/version_policy.py --base v0.1.0  앞 태그와도 비교: 판정(golden)이 옮겨 갔으면 PATCH 릴리스가 아니어야 하고
#                                                     CHANGELOG 의 그 항목([Unreleased] 포함)이 판정 영향 yes 여야 한다.
#                                                     버전이 그대로면 다음 릴리스가 MINOR 여야 하는지도 알린다
#                                                     버전을 올렸어도 그 버전이 앞 판과 같은 규칙 묶음으로 나갔고 지금 묶음의
#                                                     since 가 더 뒤면(다음 릴리스 몫) .devN 판은 버전이 그대로일 때처럼 알리고,
#                                                     릴리스 판(X.Y.Z)은 그대로 태그하면 막히므로 실패로 본다
#   python3 -I tests/version_policy.py --tag        release.yml: 지금 규칙 묶음의 since 가 이 판보다 뒤면(다음 판 몫) 막는다. 휠은 main 의 규칙 파일을
#                                                     그대로 싣기 때문이다
#   python3 -I tests/version_policy.py --site-only    사이트(docs/index.html)만: 생성기가 심은 data-build 블록이 지금 판·이 판이 낸 규칙 묶음·
#                                                     증적 형식·KAT 목록·출시일과 같은가, 보이는 머리 칩·바닥 줄이 그 블록과 같은가(pages.yml 이 배포 전에 부른다)
# 사이트 검사(check_site): docs/index.html 이 있으면 위 두 꼴에서도 늘 돈다. 그래서 CI version-policy 작업과 release.yml 이 판을 올렸는데
#   사이트를 다시 만들지 않은 커밋·태그를 멈춘다(판 올림과 사이트 재빌드는 같은 커밋에, CONTRIBUTING.md 'Releases'). 설치본처럼 docs/ 가 없으면 건너뛴다.
#   다음 릴리스 몫 규칙 묶음(since 가 지금 판보다 뒤)이 트리에 있으면 사이트는 이 판이 낸 묶음과 비교하고, 다음 판 것일 수 있는 KAT 목록·증적 형식은
#   알림으로만 남긴다(판을 올리면 다시 엄격하게 본다). 그래서 규칙을 바꾸는 PR 은 사이트 생성기 없이도 CI 를 통과한다.
# 표준 라이브러리만 쓴다. 저장소는 읽기만 한다(--base 는 git show 로 그 판의 파일을 읽는다).
# 종료: 0 맞음 · 1 어긋남 · 2 사용법 오류(git 없음, 그 판을 못 읽음)
"""Check the version policy: a release that can move a verdict is never a PATCH release."""
import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from pqlite import version as V  # noqa: E402

SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
# 다음 판을 만드는 동안의 개발 판(PEP 440 X.Y.Z.devN). 증적의 tool_version 이 다음 판 기준(CycloneDX 1.7 안내 등)을 따르게 하려고 둔다.
# 릴리스는 .devN 을 떼고 [Unreleased] 를 날짜 붙은 절로 바꿀 때다(CONTRIBUTING.md 'Releases'). release.yml 은 __version__ 이 X.Y.Z 꼴이어야 태그를 받고,
# check_tree 는 개발 판일 때 [X.Y.Z.devN] 절을 거부한다. 날짜 붙은 [0.14.0.dev0] 절 하나로 release.yml 의 날짜 확인을 넘어 PyPI 까지 가는 길을 막는다
DEV = re.compile(r"^(.+)\.dev(0|[1-9][0-9]*)$")
SECTION = re.compile(r"(?m)^## \[([^\]]+)\](?: - (.+))?$")
IMPACT = re.compile(r"(?m)^\*\*Verdict impact \(판정 영향\): (yes|none)\b")
SHA = re.compile(r"^[0-9a-f]{64}$")
SITE = os.path.join(ROOT, "docs", "index.html")
SITE_BLOCK = re.compile(r'<script type="application/json" id="data-build">(.*?)</script>', re.S)
# 보이는 판 표시: 머리 칩(v판 · 출시일)과 바닥 줄(pqproof 판 · ruleset 묶음 · format 형식 · tests 판). data-build 만 손으로 고친 사이트를 잡는다
SITE_CHIP = re.compile(r'<a class="ver-chip"[^>]*>(?:\s*<span[^>]*>)?\s*v([^\s<]+) · ([^<]*?)\s*(?:</span>\s*)?</a>')
SITE_STAMP = re.compile(r'\bpqproof ([^\s<]+) · ruleset ([^\s<]+) · format ([^\s<]+) · tests ([^\s<]+)')
SITE_SCHEMA = "pqproof-site-build 1"
# README 머리의 PyPI 배지는 판을 주소에 적는다. shields.io 의 동적 PyPI 배지는 GitHub camo 가 6시간까지 붙잡아 두어 0.10.0 배포 뒤에도
# 0.9.0 을 보였다(2026-11-29). 주소가 판마다 바뀌면 GitHub 가 새 그림을 바로 받는다
README_BADGE = re.compile(r'https://img\.shields\.io/badge/pypi-v([0-9][0-9A-Za-z.]*)-blue')
REBUILD = "rebuild docs/index.html in the same commit as the version change (CONTRIBUTING.md, Releases)"
REBUILD_SAME = ("rebuild docs/index.html for this version (the maintainer runs the site generator, CONTRIBUTING.md, Releases); "
                "a rule change for the next release gets its own ruleset entry whose since is that release (CONTRIBUTING.md, Changing a rule)")


def semver(s):
    m = SEMVER.match(s or "")
    return tuple(int(x) for x in m.groups()) if m else None


def release_of(version):
    """(릴리스 판, 개발 판인가): '0.14.0.dev0' -> ('0.14.0', True), '0.13.0' -> ('0.13.0', False)."""
    m = DEV.match(version or "")
    return (m[1], True) if m and semver(m[1]) else (version, False)


def last_release(version, changelog):
    """CHANGELOG 의 날짜 붙은 절 가운데 version 의 릴리스 판보다 앞선 가장 새 판(없으면 None)."""
    rel = semver(release_of(version)[0])
    done = [n for n, (date, _) in changelog_sections(changelog).items() if date and semver(n) and rel and semver(n) < rel]
    return max(done, key=semver, default=None)


def shown_version(version, changelog):
    """사이트·README 배지가 보일 판. 개발 판이면 last_release(없으면 version)."""
    if not release_of(version)[1]:
        return version
    return last_release(version, changelog) or version


def verdict_release_ok(v):
    """판정이 바뀌는 릴리스가 될 수 있는 버전인가: PATCH 0, 1.0 부터는 MINOR 도 0."""
    return v[2] == 0 and (v[0] == 0 or v[1] == 0)


def changelog_sections(text):
    """{'Unreleased' 또는 버전: (날짜 또는 None, 본문)}."""
    heads = list(SECTION.finditer(text))
    out = {}
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        out[m[1]] = (m[2], text[m.end():end])
    return out


def impact_of(body):
    m = IMPACT.search(body or "")
    return m[1] if m else None


def check_ruleset(doc):
    """ruleset.json 기록 꼴: 이름마다 sha256·since·verdict_impact·files, files 로 다시 계산한 해시가 sha256 과 같다."""
    bad = []
    versions = doc.get("versions") if isinstance(doc, dict) else None
    if not isinstance(versions, dict) or doc.get("current") not in (versions or {}):
        return ["scan/ruleset.json: current must name one of versions"]
    want_paths = sorted(p for p, _ in V.RULESET_FILES)
    for name, e in versions.items():
        where = f"scan/ruleset.json ruleset {name}"
        if not isinstance(e, dict):
            bad.append(f"{where}: old form (a bare hash); write sha256, since, verdict_impact and files")
            continue
        if not SHA.match(str(e.get("sha256", ""))):
            bad.append(f"{where}: sha256 is not 64 hex digits")
        if semver(e.get("since")) is None:
            bad.append(f"{where}: since {e.get('since')!r} is not a version X.Y.Z")
        if e.get("verdict_impact") not in ("yes", "no"):
            bad.append(f"{where}: verdict_impact must be yes or no")
        files = e.get("files")
        paths = sorted(str(f.get("path")) for f in files if isinstance(f, dict)) if isinstance(files, list) else None
        if name == doc["current"] and paths != want_paths:
            bad.append(f"{where}: the current ruleset must list the rule files {want_paths}")
        elif not paths or any(p not in V.TOOL_NAMES for p in paths) or len(set(paths)) != len(paths):
            bad.append(f"{where}: files must list rule files that pqlite/version.py TOOL_NAMES knows, once each")
        elif V.ruleset_digest({f["path"]: f.get("sha256") for f in files}, paths) != e.get("sha256"):
            got = V.ruleset_digest({f["path"]: f.get("sha256") for f in files}, paths)
            bad.append(f"{where}: the hashes in files give {got}, not sha256")
        # 별칭(주석만 고친 판, 규칙 묶음 5부터): files 로 다시 계산한 해시가 sha256 과 같아야 한다
        for a in e.get("aliases") or []:
            af = a.get("files") if isinstance(a, dict) else None
            ap = sorted(str(f.get("path")) for f in af if isinstance(f, dict)) if isinstance(af, list) else None
            if not ap or V.ruleset_digest({f["path"]: f.get("sha256") for f in af}, ap) != a.get("sha256"):
                bad.append(f"{where}: an alias must list files whose hashes give its sha256")
        cf = e.get("comment_free")
        if cf is not None and (not isinstance(cf.get("files"), list) or
                               V.ruleset_digest({f["path"]: f.get("sha256") for f in cf["files"]}, [f["path"] for f in cf["files"]]) != cf.get("sha256")):
            bad.append(f"{where}: comment_free.files must give comment_free.sha256")
    every = [h for e in versions.values() if isinstance(e, dict) for h in [e.get("sha256")] + [a.get("sha256") for a in e.get("aliases") or []]]
    if len(set(every)) != len(every):
        bad.append("scan/ruleset.json: two ruleset names (or aliases) share a hash")
    return bad


def check_tree(version, changelog, ruleset_doc):
    """지금 트리의 버전·CHANGELOG·ruleset.json 이 정책에 맞는지. 어긋난 것의 목록([] 이면 맞다)."""
    bad = []
    rel, dev = release_of(version)
    v = semver(rel)
    if v is None:
        return [f"tool version {version!r} is not X.Y.Z or X.Y.Z.devN"]
    sections = changelog_sections(changelog)
    if dev:
        if rel in sections:
            bad.append(f"CHANGELOG.md already has '## [{rel}]', but the tool version is still {version}: drop .dev from __version__")
        if "Unreleased" not in sections:
            bad.append(f"the development version {version} needs a '## [Unreleased]' entry in CHANGELOG.md")
        for n in sections:
            if release_of(n)[1]:
                bad.append(f"CHANGELOG.md has '## [{n}]': a development version gets no entry of its own, write under [Unreleased]")
    elif version not in sections:
        bad.append(f"CHANGELOG.md has no '## [{version}]' entry")
    for name in [n for n in (version, "Unreleased") if n in sections]:
        if impact_of(sections[name][1]) is None:
            bad.append(f"CHANGELOG.md [{name}] has no '**Verdict impact (판정 영향): yes|none' line")
    if impact_of(sections.get(version, (None, ""))[1]) == "yes" and not verdict_release_ok(v):
        bad.append(f"CHANGELOG.md says verdict impact yes for {version}, a PATCH release: verdict changes bump MINOR "
                   "(MAJOR from 1.0)")
    bad += check_ruleset(ruleset_doc)
    if bad and any(b.startswith("scan/ruleset.json: current") for b in bad):
        return bad
    for name, e in (ruleset_doc.get("versions") or {}).items():
        if not isinstance(e, dict) or semver(e.get("since")) is None:
            continue
        since = semver(e["since"])
        later = since > v or (dev and since == v)  # 개발 판에서는 그 릴리스 판의 묶음도 아직 안 낸 것
        if e.get("verdict_impact") == "yes":
            if not verdict_release_ok(since):
                bad.append(f"ruleset {name} has verdict impact yes but first ships in {e['since']}, a PATCH release")
            sec = e["since"] if e["since"] in sections else ("Unreleased" if later else None)
            if sec is None:
                bad.append(f"ruleset {name}: CHANGELOG.md has no entry for {e['since']}")
            elif sec not in sections:
                pass  # 아직 안 낸 묶음인데 [Unreleased] 가 없다: 아래에서 한 번 알린다
            elif impact_of(sections[sec][1]) != "yes":
                bad.append(f"ruleset {name} has verdict impact yes, but CHANGELOG.md [{sec}] does not say yes")
        if later and "Unreleased" not in sections:
            bad.append(f"ruleset {name} ships in {e['since']}, after this version {version}, but CHANGELOG.md has no [Unreleased] entry")
    return bad


def golden_moves(gold_base, gold_now):
    """두 판 모두에 있는 golden 사례 중 판정·검사 상태·숫자가 다른 것(묶음 이름 칸은 빼고 본다)."""
    strip = lambda g: {k: v for k, v in g.items() if k != "ruleset_version"}  # noqa: E731
    return sorted(c for c in set(gold_base) & set(gold_now) if strip(gold_base[c]) != strip(gold_now[c]))


def shipped_ruleset(doc, version):
    """version 이 낸 규칙 묶음 이름: since 가 version 이하인 기록 중 since 가 가장 늦은 것(없으면 None)."""
    v = semver(version)
    best = None
    for name, e in (doc.get("versions") or {}).items():
        s = semver((e or {}).get("since")) if isinstance(e, dict) else None
        if s is not None and v is not None and s <= v and (best is None or s > best[0] or (s == best[0] and name == doc.get("current"))):
            best = (s, name)
    return best[1] if best else None


def check_tag(version, ruleset_now):
    """릴리스 태그 때만: 휠은 main 의 규칙 파일을 그대로 싣는다. 지금 규칙 묶음이 다음 판 몫(since 가 이 버전보다 뒤)이면
    그 규칙 변경이 이 판(PATCH 일 수 있음)에 섞여 나가므로 막는다. 평소 CI 는 같은 상태를 다음 릴리스 몫으로 보고 알림만 낸다."""
    cur = ruleset_now.get("current")
    since = (ruleset_now.get("versions", {}).get(cur) or {}).get("since")
    if release_of(version)[1]:
        return [f"{version} is a development version: drop .devN before tagging"]
    v, s = semver(version), semver(since)
    if v is None or s is None:
        return [f"cannot compare tag version {version!r} with ruleset {cur} since {since!r}"]
    if s > v:
        return [f"a v{version} tag would ship ruleset {cur}, recorded for {since}: release {since} instead, or set its since to {version} "
                f"if this release ships it (a MINOR when its verdict impact is yes); delete a refused tag and tag the fixed commit"]
    return []


def check_release(version, base_version, ruleset_now, ruleset_base, gold_now, gold_base, changelog=None):
    """앞 판(base)과 비교. (어긋난 것, 알림). 판정이 옮겨 갔으면 PATCH 릴리스가 아니어야 하고, CHANGELOG 의 그 항목(버전이 같으면
    [Unreleased])이 판정 영향 yes 여야 한다. 버전이 같으면 다음 릴리스가 MINOR 여야 하는지 알린다.
    버전은 올렸지만 그 버전이 앞 판과 같은 규칙 묶음으로 나갔고 지금 규칙 묶음이 아직 안 낸 것(since 가 이 버전보다 뒤)이면, 판정 이동은
    다음 릴리스 몫으로 보고 버전이 같을 때처럼 다룬다(0.1.1 을 올린 뒤 0.2.0 규칙을 고치는 동안)."""
    bad, notes = [], []
    rel, dev = release_of(version)
    v, b = semver(rel), semver(base_version)
    if v is None or b is None:
        return [f"cannot compare versions {version!r} and {base_version!r}"], notes
    moved = golden_moves(gold_base, gold_now)
    cur_now, cur_base = ruleset_now.get("current"), ruleset_base.get("current")
    new_rs = cur_now != cur_base
    rs_impact = (ruleset_now.get("versions", {}).get(cur_now) or {}).get("verdict_impact") if new_rs else None
    needs_minor = bool(moved) or rs_impact == "yes"
    why = ", ".join(([f"golden cases moved: {', '.join(moved)}"] if moved else [])
                    + ([f"ruleset {cur_base} -> {cur_now} with verdict impact yes"] if rs_impact == "yes" else []))
    pending = v > b and new_rs and shipped_ruleset(ruleset_now, rel) == cur_base
    since = (ruleset_now.get("versions", {}).get(cur_now) or {}).get("since")
    s = semver(since)
    if cur_now not in (ruleset_base.get("versions") or {}) and s is not None and (s <= b or s < v):
        # check_tag trusts since alone, so a back-dated new ruleset would pass a PATCH tag: stop it on the pull request that adds it
        bad.append(f"ruleset {cur_now} is new since {base_version}, but its since {since} is not a release after {base_version} that is at least "
                   f"{rel}: set since to the release that will ship it")
    if v < b or (dev and v == b):
        bad.append(f"version {version} is older than {base_version}")
    elif pending and not dev:
        bad.append(f"__version__ {version} is a release version, but ruleset {cur_now} is recorded for {since}: a v{version} tag would ship it. "
                   f"Use {since}, or {version}.dev0 until then")
    elif v == b or pending:
        head = f"unreleased changes since {base_version}" if v == b else f"{version} shipped ruleset {cur_base}; ruleset {cur_now} ships in {since}"
        notes.append(head + ": " + (f"the next release must be MINOR ({why})" if needs_minor else "no verdict moved, a PATCH release is allowed"))
    elif needs_minor and (v[0], v[1]) == (b[0], b[1]):
        bad.append(f"{version} is a PATCH release after {base_version}, but {why}: bump MINOR (MAJOR from 1.0)")
    elif needs_minor and v[0] >= 1 and v[0] == b[0]:
        bad.append(f"{version} keeps MAJOR {v[0]} after {base_version}, but {why}: from 1.0 a verdict change bumps MAJOR")
    if needs_minor and changelog is not None and v >= b:
        sections = changelog_sections(changelog)
        # 개발 판: 앞 판 뒤에 낸(태그 없는) 절이나 [Unreleased] 가운데 하나가 판정 영향 yes 면 된다
        secs = ([n for n in sections if n == "Unreleased" or (semver(n) and b < semver(n) < v)] if dev
                else ["Unreleased" if v == b or pending else version])
        if not any(impact_of(sections.get(sec, (None, ""))[1]) == "yes" for sec in secs):
            bad.append(f"{why}, but CHANGELOG.md {', '.join(f'[{sec}]' for sec in secs) or '[Unreleased]'} does not say verdict impact yes")
    return bad, notes


def site_info(path=SITE, text=None):
    """docs/index.html 에 사이트 생성기가 심은 data-build 블록(dict). 블록이 없거나 깨졌으면 None. text 를 주면 파일 대신 그 글을 읽는다."""
    if text is None:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    m = SITE_BLOCK.search(text)
    if not m:
        return None
    try:
        info = json.loads(m.group(1))
    except ValueError:
        return None
    return info if isinstance(info, dict) else None


def kat_counts(doc):
    """scan/kat-kpqc.json 의 숫자: 알고리즘·파라미터 세트·판(변형 포함)·발췌가 있는 판 수와 알고리즘별 최신판."""
    algs = doc.get("algorithms") or {}
    params = [p for a in algs.values() for p in (a.get("params") or {}).values()]
    variants = [v for p in params for v in (p.get("variants") or [])]
    latest = {}
    for aid, a in algs.items():
        vs = sorted({v.get("version") for p in (a.get("params") or {}).values() for v in (p.get("variants") or []) if v.get("latest")})
        latest[aid] = vs[0] if len(vs) == 1 else vs
    return {"algorithms": len(algs), "params": len(params), "versions": len(variants),
            "excerpts": sum(1 for v in variants if v.get("excerpt")),
            "references": sum(1 for v in variants if v.get("role") == "reference"), "latest": latest}


def site_visible(text):
    """보이는 판 표시: {'chip': (판, 출시일) 또는 None, 'stamp': (판, 묶음, 형식, 시험 판) 또는 None}."""
    chip, stamp = SITE_CHIP.search(text), SITE_STAMP.search(text)
    return {"chip": (chip[1], chip[2].strip()) if chip else None, "stamp": stamp.groups() if stamp else None}


def site_expected(version, rules):
    """사이트가 보여야 할 규칙 묶음과 알림. 이 판이 낸 묶음(shipped_ruleset)이 current 와 다르면 current 는 다음 릴리스 몫이라
    (규칙 묶음 이름, 알림)을 돌려준다. 그때 트리의 KAT 목록·증적 형식도 다음 판 것일 수 있어 사이트와 비교하지 않는다."""
    current = rules.get("current")
    shipped = shipped_ruleset(rules, version)
    if shipped is None or str(shipped) == str(current):
        return current, None
    since = ((rules.get("versions") or {}).get(current) or {}).get("since")
    return shipped, (f"ruleset {current} ships in {since}, after {version}: the site keeps describing {version} (ruleset {shipped}), "
                     "and its KAT list and evidence format are compared again when the version moves")


def check_site(version, ruleset_current, fmt, reads, info, kat, release_date=None, visible=None):
    """사이트가 지금 판으로 만들어졌는지. 어긋난 것의 목록([] 이면 맞다). info 는 site_info() 결과, kat 은 kat_counts() 결과.
    ruleset_current 는 이 판이 낸 규칙 묶음(site_expected). kat·fmt·reads 가 None 이면 그 비교를 건너뛴다(다음 릴리스 몫 묶음이 있을 때).
    release_date 는 CHANGELOG 의 그 판 날짜(None 이면 건너뜀, '' 이면 날짜 없음), visible 은 site_visible() 결과(None 이면 건너뜀)."""
    if info is None:
        return [f"docs/index.html has no readable data-build block: {REBUILD}"]
    if info.get("schema") != SITE_SCHEMA:
        return [f"docs/index.html data-build schema is {info.get('schema')!r}, not {SITE_SCHEMA!r}: {REBUILD}"]
    bad = []
    for key, what in (("tool_version", "the tool version"), ("tests_version", "the public test numbers (section D)"),
                      ("example_version", "the example output"), ("release_top", "the top release entry (section I)")):
        if info.get(key) != version:
            bad.append(f"docs/index.html shows {info.get(key)} for {what}, the package is {version}: {REBUILD}")
    # 판은 그대로인데 내용만 다르면 판 올림 안내가 아니라 이 판으로 다시 만들라는 안내
    fix = REBUILD if info.get("tool_version") != version else REBUILD_SAME
    if str(info.get("ruleset")) != str(ruleset_current):
        bad.append(f"docs/index.html was built for ruleset {info.get('ruleset')}, but {version} ships ruleset {ruleset_current}: {fix}")
    if fmt is not None and info.get("format_version") != fmt:
        bad.append(f"docs/index.html was built for evidence format {info.get('format_version')}, the tool writes {fmt}: {fix}")
    if reads is not None and list(info.get("format_reads") or []) != list(reads):
        bad.append(f"docs/index.html says --verify reads formats {info.get('format_reads')}, the tool reads {list(reads)}: {fix}")
    if kat is not None:
        site_kat = info.get("kat") or {}
        for key in ("algorithms", "params", "versions", "excerpts", "references", "latest"):
            if site_kat.get(key) != kat.get(key):
                bad.append(f"docs/index.html KAT list {key} is {site_kat.get(key)}, scan/kat-kpqc.json gives {kat.get(key)}: {fix}")
    if release_date is not None:
        if not release_date:
            bad.append(f"CHANGELOG.md has no date for [{version}], so the site's version chip has none: date the section in the version change")
        elif info.get("release_date") != release_date:
            bad.append(f"docs/index.html shows release date {info.get('release_date')}, CHANGELOG.md gives {release_date} for {version}: {fix}")
    if visible is not None:
        chip, stamp = visible.get("chip"), visible.get("stamp")
        if chip is None:
            bad.append(f"docs/index.html has no visible version chip (v<version> · <date>): {fix}")
        elif chip != (info.get("tool_version"), info.get("release_date") or ""):
            bad.append(f"docs/index.html version chip reads v{chip[0]} · {chip[1]}, its data-build block says "
                       f"{info.get('tool_version')} · {info.get('release_date')}: {fix}")
        want = (info.get("tool_version"), str(info.get("ruleset")), str(info.get("format_version")), info.get("tests_version"))
        if stamp is None:
            bad.append(f"docs/index.html has no visible build line (pqproof <version> · ruleset · format · tests): {fix}")
        elif tuple(stamp) != tuple(str(x) for x in want):
            bad.append(f"docs/index.html build line reads pqproof {stamp[0]} · ruleset {stamp[1]} · format {stamp[2]} · tests {stamp[3]}, "
                       f"its data-build block says {' · '.join(str(x) for x in want)}: {fix}")
    if info.get("stale") is not False:
        bad.append(f"docs/index.html was built with --allow-stale (a local preview, not for publishing): {REBUILD}")
    return bad


def site_problems(notes=None):
    """지금 트리의 docs/index.html 검사(check_site 를 지금 값으로). docs/ 가 없으면(설치본) None. notes(list)를 주면 알림을 더한다."""
    if not os.path.isfile(SITE):
        return None
    changelog = read("CHANGELOG.md")
    version = shown_version(V.tool_version(), changelog)
    expect, pending = site_expected(version, json.loads(read("scan/ruleset.json")))
    if pending and notes is not None:
        notes.append(pending)
    kat = None if pending else kat_counts(json.loads(read("scan/kat-kpqc.json")))
    fmt, reads = (None, None) if pending else (V.FORMAT_VERSION, V.FORMAT_READS)
    date = (changelog_sections(changelog).get(version) or (None, ""))[0]
    with open(SITE, encoding="utf-8") as f:
        text = f.read()
    return check_site(version, expect, fmt, reads, site_info(text=text), kat, release_date=(date or "").strip(), visible=site_visible(text))


def readme_problems(version):
    """README.md·README.ko.md 의 PyPI 배지 판이 지금 판과 같은가(README 가 없으면 건너뛴다)."""
    bad = []
    for name in ("README.md", "README.ko.md"):
        if not os.path.isfile(os.path.join(ROOT, name)):
            continue
        found = README_BADGE.findall(read(name))
        if found != [version]:
            bad.append(f"{name}: the PyPI badge says {', '.join('v' + v for v in found) or 'no version'}; "
                       f"set it to img.shields.io/badge/pypi-v{version}-blue in the same commit as the version change")
    return bad


def git_show(ref, path):
    r = subprocess.run(["git", "-C", ROOT, "show", f"{ref}:{path}"], capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        raise OSError(r.stderr.strip() or f"git show {ref}:{path} failed")
    return r.stdout


def read(path):
    with open(os.path.join(ROOT, *path.split("/")), encoding="utf-8") as f:
        return f.read()


def ruleset_doc(text):
    """ruleset.json 을 새 꼴로 읽는다(옛 꼴의 맨 해시는 {"sha256": …} 로 감싼다)."""
    doc = json.loads(text)
    doc["versions"] = {k: (v if isinstance(v, dict) else {"sha256": v}) for k, v in doc.get("versions", {}).items()}
    return doc


def main(argv=None):
    ap = argparse.ArgumentParser(description="PQ-Proof version policy")
    ap.add_argument("--base", default=None, help="an earlier release (tag or commit) to compare with")
    ap.add_argument("--site-only", action="store_true", help="check only that docs/index.html was built for this version")
    ap.add_argument("--tag", action="store_true", help="the release workflow: this tree is about to be published as __version__")
    a = ap.parse_args(argv)
    if a.tag and a.site_only:
        ap.error("--tag checks the whole release tree and does not go with --site-only")
    version = V.tool_version()
    site_notes = []
    try:
        site = site_problems(site_notes)
    except (OSError, ValueError) as e:
        print(f"version policy: cannot read the site or the KAT list: {e}", file=sys.stderr)
        return 2
    if a.site_only:
        if site is None:
            print("version policy: no docs/index.html to check", file=sys.stderr)
            return 2
        print(f"version policy: site docs/index.html against pqproof {version}")
        for n in site_notes:
            print(f"  note: {n}")
        for b in site:
            print(f"  FAIL {b}")
        print("version policy: " + ("ok" if not site else f"{len(site)} problem(s)"))
        return 1 if site else 0
    try:
        changelog = read("CHANGELOG.md")
        raw_rules = json.loads(read("scan/ruleset.json"))
    except (OSError, ValueError) as e:
        print(f"version policy: cannot read {e}", file=sys.stderr)
        return 2
    bad = check_tree(version, changelog, raw_rules) + readme_problems(shown_version(version, changelog))
    notes = list(site_notes)
    if a.tag:
        bad += check_tag(version, ruleset_doc(json.dumps(raw_rules)))
    if a.base:
        try:
            init = git_show(a.base, "src/pqproof/__init__.py")
            base_version = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)[1]
            r_base = ruleset_doc(git_show(a.base, "scan/ruleset.json"))
            g_base = json.loads(git_show(a.base, "tests/golden/verdicts.json"))["runs"]
            g_now = json.loads(read("tests/golden/verdicts.json"))["runs"]
        except (OSError, ValueError, TypeError, KeyError) as e:
            print(f"version policy: cannot read {a.base}: {e}", file=sys.stderr)
            return 2
        more, rel_notes = check_release(version, base_version, ruleset_doc(json.dumps(raw_rules)), r_base, g_now, g_base, changelog)
        bad += more
        notes += rel_notes
    if site is None:
        notes.append("no docs/index.html here (an installed copy?): the site check is skipped")
    else:
        bad += site
    current = raw_rules.get("current")
    print(f"version policy: pqproof {version}, ruleset {current}" + (f", compared with {a.base}" if a.base else ""))
    for n in notes:
        print(f"  note: {n}")
    for b in bad:
        print(f"  FAIL {b}")
    print("version policy: " + ("ok" if not bad else f"{len(bad)} problem(s)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
