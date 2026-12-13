# Governance

PQ-Proof is maintainer-led. This page says who decides, how changes get into `main`, and how the project keeps going if a maintainer is no longer available. The people who hold each role are listed in [MAINTAINERS.md](MAINTAINERS.md).

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| Lead maintainer | named in MAINTAINERS.md | Final decisions. Cuts releases (`v*` tags) in the normal course. Security reports ([SECURITY.md](SECURITY.md)) and Code of Conduct reports ([CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)). Repository settings and the project site. |
| Maintainer | named in MAINTAINERS.md | Reviews and approves pull requests, triages issues and gives first replies. Can merge a pull request that has an approval and passing checks. Can create release tags, and does so when the lead maintainer is unavailable. |
| Contributor | anyone | Opens issues, discussions and pull requests under [CONTRIBUTING.md](CONTRIBUTING.md). |

## How changes are accepted

- A change to `main` goes through a pull request. It needs one approval from a maintainer other than the last person who pushed to it, and the required checks (`lint` and `test`) must pass. Repository rules enforce this.
- The lead maintainer can bypass those rules. The bypass is for release commits (version, changelog and site) and for urgent security fixes. Everything else goes through a pull request like any other change.
- Maintainers can merge a pull request without an approval, but only through a pull request with its checks visible; they cannot push to `main` directly. In the normal course every pull request gets an approval first. A maintainer merges without one only when the lead maintainer is unavailable.
- A change that can move a verdict (a rule file, see "Changing a rule" in CONTRIBUTING.md) also needs the lead maintainer's approval and a CHANGELOG entry with its verdict impact.
- Only admins and maintainers can create release tags (`v*`), and the lead maintainer normally does. The release workflow publishes to PyPI from those tags only, with signed build provenance.

## Releases

While PQ-Proof is 0.x, a release comes out when it is ready. A MINOR release can move verdicts, and [CHANGELOG.md](CHANGELOG.md) says so under "Verdict impact". To keep the rules fixed, pin an exact version (`pqproof==0.14.0`). `~=0.14.0` also takes 0.14 PATCH releases, which the version policy keeps from moving a verdict in the golden cases, but a security fix that comes out in the next MINOR ([SECURITY.md](SECURITY.md)) does not reach it; `~=0.14` also takes later 0.x lines, which can move verdicts. TLS results still depend on the server and the trust store. A release ships the rule files on `main` as they are, so the release workflow does not publish a tag whose current ruleset is meant for a later release (`tests/version_policy.py --tag`). A release cadence and how long older lines get fixes are set at 1.0 ([ROADMAP.md](ROADMAP.md#10)).

## How decisions are made

Questions are settled in the issue, pull request or discussion where they come up. When people do not agree, the lead maintainer decides and writes the reason in that thread. Larger changes of direction go into [ROADMAP.md](ROADMAP.md) through a pull request, so they are reviewed like code.

## Becoming a maintainer

A contributor with a record of reviewed contributions can be invited by the lead maintainer. The invitation is a pull request that adds the person to MAINTAINERS.md. A maintainer who wants to step down opens a pull request that removes their name.

## Continuity

The project has to be able to go on within a week if any one person is no longer available.

- Maintainers can create and close issues, review pull requests and merge approved ones without the lead maintainer.
- A maintainer can cut a release. Set the version and the CHANGELOG section in a pull request, and merge it without an approval if no other maintainer can review it. The site generator is not needed: edit the `data-build` block and the visible version lines in `docs/index.html` by hand, and `python3 -I tests/version_policy.py --site-only` lists every value that still differs. When CI and `python3 -I tests/version_policy.py --tag` pass on `main`, tag `vX.Y.Z` on that commit and the release workflow publishes it. If the workflow refuses the tag, delete it and tag the fixed commit.
- A maintainer is also a maintainer of the `pqproof` project on PyPI, so releases can still be uploaded if the repository has to move.
- The lead maintainer has named a maintainer as the successor of the GitHub account that owns this repository. Under GitHub's policy, after the account owner's death is confirmed, the successor can archive the public repositories or transfer them to their own account or an organization.

## Changing this document

Open a pull request. Changes to this page need the lead maintainer's approval.
