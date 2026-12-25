# OpenID Certification

This page prepares the certification of Tugra by the [OpenID Foundation](https://openid.net/certification/). It says which profiles Tugra can claim, what is missing for each, how to make the evidence again with one command, and what the owner must do by hand.

**Tugra is not certified.** Nobody has applied, nothing was sent to the Foundation, and nothing in the README or the guides claims certification. Do not use the words "OpenID Certified" or the mark until the Foundation has listed Tugra, see [The mark](#the-mark).

- [Profiles](#profiles)
- [What is missing](#what-is-missing)
- [The evidence: one command](#the-evidence-one-command)
- [Result of the last run](#result-of-the-last-run)
- [Submission checklist](#submission-checklist)
- [The mark](#the-mark)

## Profiles

The profiles of OpenID Providers, and what Tugra does. The suite is the OpenID Foundation conformance suite, `release-v5.3.5`, pinned by digest in `scripts/conformance/compose.yaml`.

| Profile | Claim? | Plan in the local run | Reason |
|---|---|---|---|
| Basic OP | yes | `oidcc-basic-certification-test-plan` | Authorization code flow, `client_secret_basic` and `client_secret_post`, PKCE. |
| Config OP | yes | `oidcc-config-certification-test-plan` | Discovery document. |
| Back-Channel Logout OP | yes | `oidcc-backchannel-rp-initiated-logout-certification-test-plan` | [Back-channel logout](tokens.md#back-channel-logout). The logout token reaches the suite and passes. |
| RP-Initiated Logout OP | after the points in [What is missing](#what-is-missing) | `oidcc-rp-initiated-logout-certification-test-plan` | [End session endpoint](tokens.md#end-session-endpoint). Three tests pass, the others end in a screenshot that a person judges. |
| Dynamic OP | no | none | Not applicable: Tugra has no dynamic client registration, an administrator registers every client. |
| Form Post OP | no | none | Only `response_mode=query` is supported. |
| Implicit OP, Hybrid OP | no | none | Only the authorization code flow is supported (`response_types_supported` is `["code"]`). |
| Front-Channel Logout OP, Session OP | no | none | Not built. |
| 3rd Party-Init OP | no | none | Not built. |

Each claim is made for one deployment and one version. The Foundation lists the profile together with the version that was tested.

## What is missing

Nothing makes a test fail, but these points can make the Foundation reject a profile, because a person looks at the screenshots of the tests that end in `REVIEW`:

1. **An invalid or missing `id_token_hint` shows a confirmation page, not an error page.** The tests `oidcc-rp-initiated-logout-modified-id-token-hint`, `-bad-id-token-hint` and `-no-id-token-hint` say "the server must show an error page". Tugra treats a hint that is not valid like a missing one and asks the user to confirm, as OpenID Connect RP-Initiated Logout 1.0 allows (the user is asked, nothing ends without the click). The test text asks for an error page, so the reviewer may refuse the screenshot. Decide before submitting: either accept the risk and claim the profile, or change the endpoint to answer `400` for a hint that is present and not valid (a missing hint still asks). This changes the behavior that [tokens.md](tokens.md#end-session-endpoint) and [decisions.md](decisions.md) describe, so it needs a decision of the owner and its own change.
2. **`acr_values` and `claims` are ignored.** Basic OP ends in a warning for `oidcc-ensure-request-with-acr-values-succeeds` and `oidcc-claims-essential`. Both are allowed by the specification (the parameters are voluntary) and the warnings are accepted by the Foundation, which lists them in the submission. See [Result of the last run](#result-of-the-last-run).
3. **The scope `address` is not supported**, so `oidcc-scope-address` and `oidcc-scope-all` are skipped. The scope is optional.
4. **The user of the suite has no verified phone number**, so `oidcc-scope-phone` ends in a warning. The scope is supported, the claims are left out as the user has none.
5. **The certification run has to be on a public deployment**, see the checklist: the hosted suite of the Foundation cannot reach `tugra.test` or `localhost`.

## The evidence: one command

```sh
scripts/conformance/run.sh
```

It needs Docker with Compose, `openssl` and Python 3, a few GB of images and some tens of minutes. It builds Tugra from the checkout, starts it with PostgreSQL, a TLS proxy and the conformance suite (all in local containers), runs the four plans of [Profiles](#profiles) and compares every test with `scripts/conformance/expected.json`. A test that is worse than listed there fails the run and is named. Secrets are made for each run, and nothing leaves the machine.

The log package of each plan, the zip that the suite exports for a plan, is saved in `conformance-logs/` (`LOG_DIR` changes the place), one file per plan:

- `oidcc-config-certification-test-plan.zip`
- `oidcc-basic-certification-test-plan.zip`
- `oidcc-rp-initiated-logout-certification-test-plan.zip`
- `oidcc-backchannel-rp-initiated-logout-certification-test-plan.zip`

The nightly job `conformance` of `nightly.yml` makes the same files and keeps them as the artifact `conformance-logs` for 30 days. A fresh checkout makes the complete package with this command alone. A run with names of tests (`scripts/conformance/run.sh oidcc-refresh-token`) saves a package with only those tests: do not keep it.

These logs are Tugra's own evidence. The Foundation takes the logs of the suite **it hosts**, see the checklist, so the zip files are for review before the real run, and they show which tests need a screenshot.

To look at the pages of the tests that end in `REVIEW`, start the stack with `KEEP=1 scripts/conformance/run.sh` and open `https://127.0.0.1:18443`. Remove it with `docker compose -p tugra-conformance down -v`.

Only one copy may run at a time on a machine: the project name and the port `18443` are fixed,.

## Result of the last run

Run of 2026-12-25, from `main` at `e40ad76` with the changes of this page, suite `release-v5.3.5`:

| Plan | Tests | Result |
|---|---|---|
| Config OP | 1 | passed |
| Basic OP | 35 | 22 passed, 6 warnings, 4 to review, 3 skipped, none failed |
| RP-Initiated Logout OP | 11 | 3 passed, 8 to review, none failed |
| Back-Channel Logout OP | 2 | passed |

Every test that is not `PASSED` is listed with its reason in `scripts/conformance/expected.json` and in [decisions.md](decisions.md#conformance-results).

The first run of the logout plans found one fault, which is fixed: with only a `state` and no application (`oidcc-rp-initiated-logout-only-state`), the confirmation form was refused as expired, because its token was bound to the state that the form did not carry.

## Submission checklist

The Foundation's own steps are on [How to submit your certification request](https://openid.net/how-to-submit-your-certification-request/). They change, so read that page again before you start. This is the checklist for Tugra. **Every step marked "owner" is a decision, a payment or a signature that only the owner can do.** Nobody else, and no tool, does them.

1. **Decide the open points** of [What is missing](#what-is-missing): which profiles to claim, and what to do about the hint pages. (owner)
2. **Pick the version.** Certify a release, for example `v1.3.0`, not `main`. The Foundation lists the name and the version of the deployment. Do not change a certified release: a new version needs a new request for the changes that matter.
3. **Run a public deployment** of that release, with a real domain name and a certificate from a public authority, a tenant, a user and the clients that the suite needs. The hosted suite must reach it from the internet. Use the configuration of `scripts/conformance/tugra.yaml` as the model (clients `one`, `two`, `post`, `logout-one`, `logout-two`, `backchannel-one`, `backchannel-two`), with real secrets that you keep out of the repository, and `TUGRA_OUTBOUND_ALLOWED_HOSTS` is not needed for the hosted suite because its logout address is public. (owner: the host, the domain, the secrets)
4. **Run the plans on the hosted suite** at <https://www.certification.openid.net/>, with the same variants as `run.py` (`PLANS`: for Basic OP `server_metadata=discovery` and `client_registration=static_client`, for the logout plans `response_type=code` and `client_registration=static_client`). Sign in to the suite with an account that it offers, create each plan, paste the configuration that `run.py` builds (`configuration()`), and run the tests. The browser steps of `run.py` (`browser()`, `logout_browser()`) show what a person does on each page. The suite offers the configuration as JSON in the plan page. (owner: the suite account)
5. **Upload the screenshots** for the tests that end in `REVIEW` (see `expected.json`: the second sign-in page, the error pages, the sign-out pages). The suite asks for them on the test page. Take them from the real pages of the deployment.
6. **Publish the plans for certification** ("Publish for certification" on each plan page) and download one zip per plan.
7. **Pay the fee.** The Foundation's fee schedule and the payment page say how much it is; members pay less, and the amount depends on the date. You enter the entity name, the email of the implementer and the deployment name and version, and you receive a payment code. (owner: the money, the entity, the membership if any)
8. **Submit** at <https://submissions.openid.net/>: an email address that somebody reads, the entity name, the deployment name and version, the payment code, the declaration of conformance (the signer and the authorized contact), and the zip files of step 6. (owner)
9. **Sign the declaration of conformance.** The signer gets an email with the subject "Declaration of Conformance signing" and signs it electronically. The request waits until then. (owner: the signature)
10. **Wait for the answer.** The Foundation writes to the address of step 8 when the request is approved or when something is wrong. A refusal names the tests.
11. **After it is listed**, mention certification for the listed profiles and version only, and follow [The mark](#the-mark).

Not needed for the profiles above: an attestation statement (only the Dynamic OP profile needs one).

## The mark

The "OpenID Certified" mark may be used only by an organization that has been certified, in the ways of the Foundation's [Certification Terms and Conditions](https://openid.net/certification/) (section 3(d), linked from the page about the mark). So:

- Until the Foundation lists Tugra, the README, the guides, the website, the release notes and the panel do not say "certified", "OpenID Certified" or show the mark. The wording "passes the conformance suite" is true and may be used, with the plan names and the version, as in [decisions.md](decisions.md#conformance-results). It must not suggest that the Foundation approved anything.
- After the listing, use the mark only as the Foundation's page allows (unchanged, with the listed profiles and version), and read section 3(d) again before the first use. Check who is the certified party: the entity that paid and signed.
- A check before every release note: `grep -ri "openid certified" README.md docs --exclude=certification.md` finds nothing until the owner confirms the listing. Remove `OpenID Certification` from the list "Later" in [scope.md](scope.md) in the same change that adds the mark.
