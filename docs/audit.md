# Audit events

Tugra records who did what, in the table `audit_events`, one log per tenant. An event holds ids, names and states. It never holds a password, a token, a client secret or a hash, and the logs of Tugra never do either: tests check both.

An event has a time, an `action`, an `outcome`, the actor, the target, and a few `details`.

- **Outcome:** `success`, `failure` (an attempt that did not work, such as a wrong password) or `denied` (a change that the escalation rules refused).
- **Actor:** `user` or `client` with its id and the realm where it is known, `configuration` (id `file`) when the configuration file is applied at startup, or `command_line` when someone runs a command of the binary, such as `tugra mfa reset`. A failed sign-in has the actor `anonymous`, because nobody is known.
- **Target:** the type and id of what it was done to.
- A system administrator who acts in a tenant is in that tenant's log with the realm `system`. Creating a tenant is in the log of the system realm.

## What is recorded

| Action | When |
|---|---|
| `user.sign_in` | A sign-in through the direct API or the built-in sign-in page. A sign-in on the page has `via: browser` in its details, one that the application at a `login_url` accepted has `via: login_url`. Both have `amr` in the details too, and a sign-in that needs a second factor leaves its event only when the code is right. Direct API: `amr` in the details lists how the user signed in (`pwd`, or `pwd`, `otp`, `mfa` after a second factor). A sign-in that needs a second factor leaves no event until the code is right. Failures say `reason`: `invalid_credentials`, `rate_limited`, or `invalid_challenge` for a challenge that is unknown, expired, used, or not for this client. The login that was typed is not stored, because it may be a password in the wrong field, and the reason is the same for accounts that exist and that do not. |
| `panel.sign_in` | A sign-in to the admin panel. `success`: the actor is the user, the target is the `panel_session`, and `amr` in the details says how they signed in (`pwd`, or `pwd`, `otp`, `mfa`). It is recorded when the session starts, so after the second factor. `failure`: the actor is `anonymous`, the target is the tenant, and `reason` is `invalid_credentials` (also for an unknown realm), `rate_limited`, `no_access` (the password was right but the user has no `tugra:` permission and is not in the system realm) or `invalid_challenge`. The answer to the person is the same for `invalid_credentials` and `no_access`. The login that was typed is not stored. |
| `panel.sign_out` | A person signed out of the admin panel. The target is the `panel_session`. |
| `panel.session_end` | An admin panel session ended without a sign-out. The actor is `anonymous`; details give the `user` and a `reason`: `idle` (30 minutes without a request), `longest` (8 hours after sign-in), or `permission_lost` (the user no longer holds any `tugra:` permission). A session that ends because of a password change, a password reset, a second factor reset, a suspension or a deletion is recorded by that event, and the session is closed with it. |
| `login_challenge.create` | A browser was sent to the `login_url` of a client. The actor is anonymous. |
| `login_challenge.accept`, `reject` | The `login_client` answered a login challenge. Details name the client whose user signs in; `reject` says the error as `reason`. An accept with a subject that may not sign in is a `failure` with `reason: invalid_subject`. |
| `user.password_change` | A user changes their own password, with the direct API or, with `via: account`, on the [account page](tokens.md#account-page). Failures as for sign-in. A user who has a second factor and sends no code or a wrong one gives `failure` with the `reason` `mfa_required`, `invalid_code` or `rate_limited`, and the actor is the user. |
| `user.mfa_enroll` | A user confirmed a second factor with a code: `via: challenge` at sign-in and `via: session` when signed in (direct API), `via: browser` at the sign-in page, `via: account` on the self-service page `/account/mfa`, `via: panel` at the sign-in of the admin panel. Details name the client. `failure` has a `reason`: `invalid_code`, `rate_limited` or `invalid_session` (the session of a request is not open, or not of this user and client). The actor is the user. |
| `user.mfa_remove` | A user removed their own factor with a code, in the direct API or on the self-service page (`via: account`, which also needs the password). Failures as for `user.mfa_enroll`, and `invalid_credentials` for a wrong password. |
| `user.mfa_verify` | A wrong code at the second step of a sign-in (direct API, browser with `via: browser`, or admin panel with `via: panel`): `failure` with `reason` `invalid_code` or `rate_limited`, the actor is the user, because the password was right. A right code is the `user.sign_in` event. The code is never stored. |
| `user.password_reset_request` | A reset link was asked for through the built-in page or the direct API. The actor is `anonymous`. `success` names the user the link was queued for. `failure` has a `reason`: `no_recipient` (nobody who may reset has the address) or `rate_limited`. The address is not recorded. |
| `user.password_reset` | A user set a new password with a reset link. All their sessions ended. A link that does not work leaves no event. |
| `user.email_verify_request` | Management API: a verification link was sent. `failure` has a `reason`: `not_configured`, `rate_limited`, `no_recipient` or `already_verified`. The address is not recorded. |
| `user.email_verify` | An email address was marked as verified. `via: link`: the user used the link and is the actor. `via: management`: an administrator marked it. A link that does not work leaves no event. |
| `invitation.create` | Management API: a person was invited. `failure` with `reason: no_recipient`: the address belongs to a user that the invitation leaves alone, so nothing was sent. Other failures: `not_configured`, `rate_limited`. `denied`: the roles break an escalation rule. The address is not recorded. |
| `invitation.resend`, `invitation.revoke` | Management API. A resend that fails has a `reason`: `not_configured`, `rate_limited`, `no_recipient` or `not_invited`. |
| `invitation.accept` | An invited user chose a password with the link, on the built-in page or through the direct API, and is active now. A link that does not work leaves no event. |
| `authorization.code_issue` | The authorization endpoint issued a code to a client for a signed-in user (`success`, with the scopes), or refused a request after its redirect URI was trusted (`failure`, with the OAuth error as `reason`). The actor of a failure is `anonymous`. At most 30 failures per IP address in 5 minutes are recorded. Requests before the redirect URI is trusted are not recorded. The code is never stored in an event. |
| `authorization.code_reuse_detect` | An authorization code that was already used is presented at the token endpoint again. The client session that the first use started ends, and so do its refresh tokens. The actor is the client that presented the code, the target is the ended session (or the client, if the first use had recorded none yet; a session it starts after that is ended too), and the details name the user and the client of the code. The outcome is `failure`. |
| `session.end` | A sign-out: the direct API (the client signs the session out), or the end session endpoint, which has `via: logout` and `confirmed` (`true` if the user agreed on the page) in its details, and the client if the request named one. At the end session endpoint the actor is the user and the target is the `session` of the hint, or the `sso_session` of the browser if the user agreed on the page. The [account page](tokens.md#account-page) records it with `via: account`: the actor is the user, and the target is the `session` that the user ended, or the `user` for "Sign out everywhere else". The management API also records it, with `via: management` and `user` in its details: ending one session targets the `session` or `sso_session`, ending all of them targets the `user`. A change that the escalation rules refuse is recorded as `denied`. |
| `session.reuse_detect` | A refresh token that was already used is presented again. The session ends. |
| `token.issue` | A client gets a token for the management API. |
| `token.revoke` | A client revokes a refresh token at the revocation endpoint. `success`: the session of the token ended (the target is the `session`, the details name the user and the `kind`, `refresh_token`). `failure`: the client presented a token that belongs to another client, nothing ended (the target is the session of that token). A token that does not exist, or whose session has ended, leaves no event. The token is never stored. At most 60 requests per IP address and 300 per client in 5 minutes are answered. |
| `tenant.create` | Management API. |
| `settings.update` | Management API: the settings of a tenant or of the system realm were replaced. Details: the lifetimes, the metadata claims, the page title, whether there is a logo, and `mfa` with `mfa_previous`, the policy after and before. A request without `mfa` keeps the policy, so both are the same. |
| `user.mfa_reset` | The second factor of a user was removed and their sessions ended. Management API: the actor is the caller; a user who holds a `tugra:` permission that the caller does not hold, or of the system realm, gives `denied`. Command line (`tugra mfa reset`): the actor type is `command_line` with the id `mfa reset`, the realm is `system`, and nothing in the event says who ran it, because Tugra does not know. Both target the `user`. A user without a factor leaves no event. |
| `user.create`, `update`, `delete`, `state_set`, `password_set`, `role_assign`, `role_remove` | Management API. |
| `role.create`, `update`, `delete`, `permission.create`, `delete` | Management API. A role records its permissions, and an update also the permissions before. |
| `config.create`, `config.update`, `config.claim`, `config.release` | The configuration file, at startup. The target is the tenant, permission, role, client, SMTP settings (`smtp`, with the tenant as id) or the settings of the system realm (`settings`, id `system`). A change that leaves an object as it was is not recorded. |
| `smtp.update` | Management API: SMTP settings were replaced or removed (`removed: true`). Details: host, port, security, `authenticated` and the allowed sender domains. The username and password are never recorded. |
| `smtp.test` | Management API: a test message. `failure` has a `reason`: `not_configured`, `rate_limited` or the step that failed. The recipient is not recorded. |
| `key.rotate` | Management API, system callers only. The target is the tenant whose signing key was rotated, or `system`. The event holds no key material. |
| `client.create`, `update`, `delete`, `secret_add`, `secret_remove`, `role_assign`, `role_remove` | Management API. A create or update records the grants, the flags, the scopes, how many redirect URIs there are and whether the client has a `login_url`, but not the URIs. |

Some events also queue an email to the user, a [security notice](tokens.md#security-notices): `user.password_change`, `user.password_reset`, `user.password_set`, `user.mfa_enroll`, `user.mfa_remove`, `user.mfa_reset` and `session.end` for all sessions of a user, ended by someone else, when they succeed. The notice does not change the event, and a notice that cannot be queued is logged and leaves the event as it is.

A change that a person makes in the admin panel is recorded by the same event as the same change through the API, and its details also hold `panel: true`.

Actions are named `<object>.<verb>`, with the verb in its base form (`create`, `state_set`, `reuse_detect`), or `<object>.<thing>_<verb>` for something that belongs to the object (`client.secret_add`). The names are stored in events and are the `action` label of `tugra_audit_events_total`, so they do not change without a note in the release notes.

Reads are not recorded. A request without a valid token or without the permission leaves no event, but a request that has them and breaks an escalation rule leaves a `denied` event.

## Guarantees and limits

- Lists in the details are sorted and name each value once. A detail that cannot be stored, such as one that would take the details over 4 KB, is left out and the event has `truncated: true`.
- An event is stored after what it describes, in its own write. If the write fails, Tugra logs an error with the action, actor and target, but not the details, and the action stands.
- Nothing in Tugra changes events. The log is read through the [management API](management-api.md#audit-log), `GET /api/v1/tenants/{tenant}/audit-events`, which needs `tugra:audit:read`.
- Events are kept without limit, unless the operator sets a [retention](#retention).

## Retention

By default nothing deletes events, so an upgrade loses nothing. The table grows with use.

The operator sets one retention for the whole instance with `TUGRA_AUDIT_RETENTION_DAYS`, a whole number of days from 30 to 36500. Unset or empty keeps events without limit. Any other value (`0`, a negative number, `90d`, text, less than 30) stops startup. There is no retention per tenant and no API to set it: a tenant administrator, or a system administrator with a token, cannot shorten the log. Changing it needs a restart of every replica, and a shorter value deletes the older events at once, so check the value before a rollout.

With a retention, the maintenance task of every replica deletes the events that are older than that many days, from all tenants and realms, once a minute. It works in batches of 1000 events, the oldest first, at most 100 batches a run, so a large backlog goes over several runs. Each batch is a short delete that skips rows another replica is deleting, so replicas do not wait for each other and an event is deleted once, and writing new events is never blocked. The index `audit_events_by_age` serves it.

A run that deleted events logs `audit events purged` with `count`, the `cutoff` time and `more` (`true` if the cap stopped the run). The log never names the events. Deleted events cannot be restored. Back up first, or export what you need through the API, if you must keep it longer.
