# OpenSSF Best Practices, passing level

The answers for the form of the [OpenSSF Best Practices badge](https://www.bestpractices.dev), one for each criterion of the [passing level](https://www.bestpractices.dev/en/criteria/0), as that page listed them on 2026-12-29. Copy the answer and the text into the form. Numbers and "none so far" statements are of that date: check them again before you submit.

Project URL and repository URL: `https://github.com/tugrahq/tugra`.

## For the owner

1. **Register** the project on [bestpractices.dev](https://www.bestpractices.dev) with your GitHub account and fill in the answers below.
2. **Confirm `know_secure_design` and `know_common_errors`.** They are about what the maintainer knows: the [eight design principles of Saltzer and Schroeder](https://www.bestpractices.dev/en/criteria/0?details=true), least privilege and input validation with allow lists among them, and the common classes of errors of a web service and how to counter them (the OWASP Top 10). If that is so, answer Met and say it in your own words.
3. **`crypto_keylength` is Unmet** until Tugra refuses SAML certificates with RSA keys under 2048 bits. The badge needs it (it is a MUST). That is a change of behaviour that needs a release of its own.
4. **`vulnerability_report_response`**: N/A is right only if no private report reached you by any other way, such as email.
5. **Name the advisory in the GitHub release v1.4.1** (the line that `CHANGELOG.md` has).
6. After the badge is passing, add it to the README.

## Basics

### description_good

**Met.** The README says in its first lines what Tugra is (a self-hosted identity and access management service) and what it does: https://github.com/tugrahq/tugra/blob/main/README.md

### interact

**Met.** How to get it (quick start, image ghcr.io/tugrahq/tugra): https://github.com/tugrahq/tugra/blob/main/README.md#quick-start . How to give feedback and contribute: https://github.com/tugrahq/tugra/blob/main/README.md#contributing and https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md . Bugs and ideas: https://github.com/tugrahq/tugra/issues

### contribution

**Met.** Short-lived branch, pull request into main, required checks, squash merge: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#commits-pull-requests-and-releases

### contribution_requirements

**Met.** Formatting, lint, tests, documentation and English: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#what-a-change-needs . Conventional Commits: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#commits-pull-requests-and-releases . DCO sign-off: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#sign-off

### floss_license

**Met.** Apache License 2.0: https://github.com/tugrahq/tugra/blob/main/LICENSE

### floss_license_osi

**Met.** Apache-2.0 is approved by the Open Source Initiative: https://opensource.org/license/apache-2-0

### license_location

**Met.** https://github.com/tugrahq/tugra/blob/main/LICENSE

### documentation_basics

**Met.** Installation, configuration and use: https://github.com/tugrahq/tugra/blob/main/docs/installation.md , guides: https://github.com/tugrahq/tugra/tree/main/docs/guides , architecture: https://github.com/tugrahq/tugra/blob/main/docs/architecture.md

### documentation_interface

**Met.** Management API: https://github.com/tugrahq/tugra/blob/main/docs/management-api.md and OpenAPI https://github.com/tugrahq/tugra/blob/main/docs/openapi.json . Sign-in API, OAuth 2.0 and OpenID Connect: https://github.com/tugrahq/tugra/blob/main/docs/tokens.md . Configuration file: https://github.com/tugrahq/tugra/blob/main/docs/declarative-config.md . Audit events: https://github.com/tugrahq/tugra/blob/main/docs/audit.md . The list of covered surfaces: https://github.com/tugrahq/tugra/blob/main/docs/versioning.md

### sites_https

**Met.** The website and repository (https://github.com/tugrahq/tugra), the releases and the container registry (ghcr.io) are served over HTTPS only.

### discussion

**Met.** GitHub issues and pull requests: searchable, addressable by URL, open to anyone with a GitHub account, used in a web browser. https://github.com/tugrahq/tugra/issues

### english

**Met.** All documentation is in English, and issues are taken in English: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md

### maintained

**Met.** Actively developed and released: https://github.com/tugrahq/tugra/releases and https://github.com/tugrahq/tugra/commits/main

## Change control

### repo_public

**Met.** https://github.com/tugrahq/tugra

### repo_track

**Met.** Git records the change, the author and the date: https://github.com/tugrahq/tugra/commits/main

### repo_interim

**Met.** Every change is merged through its own pull request between releases: https://github.com/tugrahq/tugra/pulls?q=is%3Apr+is%3Amerged

### repo_distributed

**Met.** Git. https://github.com/tugrahq/tugra

### version_unique

**Met.** Each release has its own version, on the tag, the image and the binary (tugra --version): https://github.com/tugrahq/tugra/releases

### version_semver

**Met.** Semantic Versioning: https://github.com/tugrahq/tugra/blob/main/docs/versioning.md

### version_tags

**Met.** Each release is a git tag vX.Y.Z: https://github.com/tugrahq/tugra/tags

### release_notes

**Met.** Each release has notes, grouped into features and fixes, one line per pull request with a title written for the notes (not a git log dump): https://github.com/tugrahq/tugra/blob/main/CHANGELOG.md and https://github.com/tugrahq/tugra/releases . Upgrade and compatibility rules: https://github.com/tugrahq/tugra/blob/main/docs/versioning.md

### release_notes_vulns

**Met.** The one publicly known vulnerability advisory (GHSA-4m8w-wv8x-2xmm, fixed in 1.4.1, no CVE; published after that release was made) is named in the notes of 1.4.1: https://github.com/tugrahq/tugra/blob/main/CHANGELOG.md . The rule for later releases: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#releases

## Reporting

### report_process

**Met.** GitHub issues with a bug report form: https://github.com/tugrahq/tugra/issues/new/choose

### report_tracker

**Met.** https://github.com/tugrahq/tugra/issues

### report_responses

**Met.** No bug report from a person outside the project has arrived yet (the repository was created on 2026-12-16). Every issue labelled bug was answered with a fix and closed: https://github.com/tugrahq/tugra/issues?q=is%3Aissue+label%3Abug

### enhancement_responses

**Met.** No enhancement request from a person outside the project has arrived yet. The enhancement issues so far, filed by the maintainer, were acted on: https://github.com/tugrahq/tugra/issues?q=is%3Aissue+label%3Aenhancement

### report_archive

**Met.** https://github.com/tugrahq/tugra/issues?q=is%3Aissue

### vulnerability_report_process

**Met.** https://github.com/tugrahq/tugra/blob/main/SECURITY.md

### vulnerability_report_private

**Met.** GitHub private vulnerability reporting is enabled: https://github.com/tugrahq/tugra/blob/main/SECURITY.md#report-a-vulnerability , https://github.com/tugrahq/tugra/security/advisories/new

### vulnerability_report_response

**N/A.** No vulnerability report from a reporter outside the project has been received in the last 6 months. The published advisory comes from the project's own review. Process: https://github.com/tugrahq/tugra/blob/main/SECURITY.md

## Quality

### build

**Met.** go build ./cmd/tugra , or docker build . for the image with the admin panel: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#development , https://github.com/tugrahq/tugra/blob/main/Dockerfile

### build_common_tools

**Met.** The Go toolchain, npm with Vite, and Docker: https://github.com/tugrahq/tugra/blob/main/Dockerfile

### build_floss_tools

**Met.** Go, Node.js, npm, Vite and Docker Engine are all FLOSS: https://github.com/tugrahq/tugra/blob/main/Dockerfile

### test

**Met.** Go tests against a real PostgreSQL, Vitest and Playwright tests for the web code, all in the repository under its license. How to run them: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#development . CI: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml

### test_invocation

**Met.** go test ./... and, in web/, npm test: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#development

### test_most

**Met.** SonarCloud reports about 86% line coverage of the Go code (2026-12-29): https://sonarcloud.io/project/overview?id=tugrahq_tugra . Fuzz targets cover the parsers of untrusted input: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml

### test_continuous_integration

**Met.** GitHub Actions runs the tests on every pull request and every push to main: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml , https://github.com/tugrahq/tugra/actions

### test_policy

**Met.** A new feature needs automated tests, and a bug fix needs a test that fails without it: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#what-a-change-needs

### tests_are_added

**Met.** Recent major changes came with tests, for example consent (https://github.com/tugrahq/tugra/pull/425) and account linking (https://github.com/tugrahq/tugra/pull/431).

### tests_documented_added

**Met.** https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#what-a-change-needs and the pull request template https://github.com/tugrahq/tugra/blob/main/.github/pull_request_template.md

### warnings

**Met.** golangci-lint (go vet, staticcheck, errcheck and others) and gofmt (https://github.com/tugrahq/tugra/blob/main/.golangci.yml), strict TypeScript (https://github.com/tugrahq/tugra/blob/main/web/tsconfig.json), SonarCloud and CodeQL: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml

### warnings_fixed

**Met.** The lint and type check jobs are required to merge and pass with no warnings, and the SonarCloud quality gate fails the job: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml , https://sonarcloud.io/project/overview?id=tugrahq_tugra

### warnings_strict

**Met.** TypeScript runs with strict, noUnusedLocals, noUnusedParameters, noFallthroughCasesInSwitch and noUncheckedIndexedAccess (https://github.com/tugrahq/tugra/blob/main/web/tsconfig.json). Go uses the default golangci-lint set plus gofmt, with SonarCloud and CodeQL security-extended on top: https://github.com/tugrahq/tugra/blob/main/.github/workflows/codeql.yml

## Security

### know_secure_design

**Unmet.** For the owner to answer: it is a statement about a person, which the repository cannot prove. Related evidence: the threat considerations per feature in https://github.com/tugrahq/tugra/blob/main/docs/decisions.md and the review in https://github.com/tugrahq/tugra/blob/main/SECURITY.md#security-review

### know_common_errors

**Unmet.** For the owner to answer, as above. Related evidence: https://github.com/tugrahq/tugra/blob/main/docs/decisions.md#security-review-before-v10

### crypto_published

**Met.** TLS, RS256 JWT signatures, AES-GCM, Argon2id, HMAC and SHA-256, TOTP (RFC 6238): https://github.com/tugrahq/tugra/blob/main/docs/tokens.md , https://github.com/tugrahq/tugra/blob/main/docs/decisions.md

### crypto_call

**Met.** No primitive is re-implemented. Cryptography comes from the Go standard library, golang.org/x/crypto, go-jose and goxmldsig: https://github.com/tugrahq/tugra/blob/main/go.mod

### crypto_floss

**Met.** All of these libraries are FLOSS: https://github.com/tugrahq/tugra/blob/main/THIRD_PARTY_LICENSES.md

### crypto_keylength

**Unmet.** The keys that Tugra makes meet the NIST minimums (RSA 2048, AES-256, SHA-256), and keys of an OpenID Connect provider under 2048 bits are refused (https://github.com/tugrahq/tugra/blob/main/internal/idp/jwks.go). But an administrator can still register a SAML certificate with a 1024-bit RSA key, and signatures made with it are accepted.

### crypto_working

**Met.** No MD4, MD5, DES, RC4 or Dual_EC_DRBG. SAML signatures with SHA-1 are refused: https://github.com/tugrahq/tugra/blob/main/docs/decisions.md . The only use of SHA-1 is HMAC-SHA-1 in TOTP, see crypto_weaknesses.

### crypto_weaknesses

**Met.** SHA-1 is used only as HMAC-SHA-1 in TOTP (RFC 6238), which authenticator apps require and which the known SHA-1 collision attacks do not break: https://github.com/tugrahq/tugra/blob/main/internal/totp/totp.go , https://github.com/tugrahq/tugra/blob/main/docs/decisions.md

### crypto_pfs

**Met.** Outgoing connections use Go's TLS with TLS 1.2 or higher and its default key exchange, which is ephemeral (ECDHE): https://github.com/tugrahq/tugra/blob/main/internal/egress/client.go . Incoming TLS is ended by the reverse proxy in front of Tugra: https://github.com/tugrahq/tugra/blob/main/docs/installation.md#exposure

### crypto_password_storage

**Met.** Argon2id with a random salt per password and the OWASP parameters: https://github.com/tugrahq/tugra/blob/main/internal/password/password.go

### crypto_random

**Met.** Keys, tokens, salts and nonces come from crypto/rand (or the AES-GCM random nonce of the standard library). math/rand appears only in a test: https://github.com/tugrahq/tugra/blob/main/internal/keys/keys.go , https://github.com/tugrahq/tugra/blob/main/internal/token/token.go , https://github.com/tugrahq/tugra/blob/main/internal/encrypt/encrypt.go

### delivery_mitm

**Met.** Source over HTTPS from GitHub, image and chart over HTTPS from ghcr.io, signed, with provenance and SBOM. How to verify: https://github.com/tugrahq/tugra/blob/main/docs/installation.md#verify-what-you-pull

### delivery_unsigned

**Met.** No hash is fetched over http. Verification uses signatures: https://github.com/tugrahq/tugra/blob/main/docs/installation.md#verify-what-you-pull

### vulnerabilities_fixed_60_days

**Met.** No known unpatched vulnerability. govulncheck and npm audit block a merge, Trivy scans the image and the repository every night, Renovate updates dependencies: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml , https://github.com/tugrahq/tugra/blob/main/.github/workflows/nightly.yml , https://github.com/tugrahq/tugra/security/advisories

### vulnerabilities_critical_fixed

**Met.** No critical vulnerability has been reported. The high severity findings of GHSA-4m8w-wv8x-2xmm were fixed and released before the advisory was published: https://github.com/tugrahq/tugra/security/advisories/GHSA-4m8w-wv8x-2xmm

### no_leaked_credentials

**Met.** GitHub secret scanning with push protection is on and has no open alert; gitleaks checks every pull request and, every night, the whole history: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml , https://github.com/tugrahq/tugra/blob/main/.github/workflows/nightly.yml , https://github.com/tugrahq/tugra/blob/main/.gitleaks.toml

## Analysis

### static_analysis

**Met.** CodeQL (security-extended), golangci-lint, govulncheck and SonarCloud run on every pull request, the release pull request included: https://github.com/tugrahq/tugra/blob/main/.github/workflows/codeql.yml , https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml , https://sonarcloud.io/project/overview?id=tugrahq_tugra

### static_analysis_common_vulnerabilities

**Met.** CodeQL with security-extended queries, SonarCloud security rules and govulncheck: https://github.com/tugrahq/tugra/blob/main/.github/workflows/codeql.yml

### static_analysis_fixed

**Met.** No open CodeQL finding and no open SonarCloud vulnerability (2026-12-29; the open code scanning alerts are Scorecard project checks). Three CodeQL results were dismissed as false positives: https://sonarcloud.io/project/overview?id=tugrahq_tugra , https://github.com/tugrahq/tugra/security/code-scanning

### static_analysis_often

**Met.** On every pull request and push to main, and weekly: https://github.com/tugrahq/tugra/blob/main/.github/workflows/codeql.yml

### dynamic_analysis

**Met.** Go fuzz tests on every pull request (https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml); OWASP ZAP and Schemathesis against a running instance, failure and conformance tests every night (https://github.com/tugrahq/tugra/blob/main/.github/workflows/nightly.yml).

### dynamic_analysis_unsafe

**N/A.** Tugra is written in Go and TypeScript, which are memory safe; the binary is built with CGO_ENABLED=0: https://github.com/tugrahq/tugra/blob/main/Dockerfile

### dynamic_analysis_enable_assertions

**Met.** Tests run with the Go race detector (go test -race), and the fuzz targets assert properties of the results, not only the absence of crashes: https://github.com/tugrahq/tugra/blob/main/.github/workflows/ci.yml

### dynamic_analysis_fixed

**Met.** A failed nightly security job opens an issue, and a finding is fixed or recorded with a reason: https://github.com/tugrahq/tugra/blob/main/CONTRIBUTING.md#three-layers-of-checks , https://github.com/tugrahq/tugra/issues?q=is%3Aissue+nightly
