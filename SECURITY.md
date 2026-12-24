# Security policy

Please do not report security problems in public issues.

## Report a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of the repository and choose **Report a vulnerability**, or go directly to <https://github.com/tugrahq/tugra/security/advisories/new>. Published advisories are listed at <https://github.com/tugrahq/tugra/security/advisories>.

Say which version you ran, what you did and what happened, and what you think the effect is. A report is answered as soon as a maintainer can, and a fix is released as a patch version with an advisory that names you, if you wish. Please give us time to release a fix before you publish details. Findings in the project's workflows, the image, the chart and the documentation count too.

## Supported versions

The latest minor line of the latest major version and the minor line before it receive security fixes. A fix is a new patch release, announced in the release notes and in a security advisory; the fix for the previous line is made on its branch `release/X.Y` and signed with the identity of that branch (see [Verify what you pull](docs/installation.md#verify-what-you-pull)). Older releases get no fixes. The releases of the `0.x` series are not supported after `1.0.0`.

[Versioning, compatibility and upgrades](docs/versioning.md#support) has the policy, says what the version number covers, and how to upgrade. You can see the running version with `tugra --version` and in the first log line.

## Security review

Before `1.0.0`, Tugra had an **internal** security review in two rounds (2026-12-21 and 2026-12-22), run by separate reviewer sessions of Claude with fresh context, in three areas each: OAuth and sessions, management authorization and tenancy, pages, mail and encryption; and then the admin panel, MFA and sign-in, and the surface added in Phase 3 (workflows and signing, the image, the chart, Docker Compose, the backup flow, the management API, tenant isolation). They attacked a running instance, the real binary with a real PostgreSQL, and did not only read code.

The second round found no critical and no high finding. It found medium and low findings, and every one is fixed or accepted with a reason: the first second factor under the policy `required` needed only the password, the work that unauthenticated callers can cause was not bounded (audit rows, password hashing, sign-in requests, client secret guesses), an account could be locked out from many addresses, some security headers were missing, and a few small items of configuration, notices and CI. What stays by design, with the reasons, is listed too: for example the audit log is kept without limit unless you set a retention, an attacker with many addresses can make 50 password guesses in 15 minutes for an account, and the SMTP test shows its failure reason to the administrator of a tenant.

The full record, with the method, the scope, the findings by class and the accepted items, is in [Security review before v1.0](docs/decisions.md#security-review-before-v10). It contains no instructions to exploit a weakness.

**An external review has not been done.** An internal review has blind spots, so an outside review is still welcome. If you want to review Tugra, please do, and report what you find as above.

Besides the review, CodeQL, fuzz tests, dependency and image scans and the OpenSSF Scorecard run in CI, and every release image and chart is signed. [Verify what you pull](docs/installation.md#verify-what-you-pull) says how to check it.
