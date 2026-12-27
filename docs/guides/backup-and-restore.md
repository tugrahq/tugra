# Backup, restore and a lost encryption key

An identity service holds the keys to every other service, so plan for its loss before you need to. This guide says what to back up, how to restore a working instance from a backup, and what a lost encryption key costs. [scripts/restore-test.sh](../../scripts/restore-test.sh) makes every statement of the restore steps run in CI, see [The restore test](#the-restore-test).

## What to back up

Two things, kept apart:

| What | Where it lives | Why |
|---|---|---|
| The PostgreSQL database | your backup of PostgreSQL | Tenants, users, password hashes, clients, roles, sessions, refresh tokens, signing keys, settings, the audit log and the email queue. It is all the state Tugra has. |
| `TUGRA_ENCRYPTION_KEY`, and every key in `TUGRA_ENCRYPTION_DECRYPT_KEYS` while you keep dumps that need it | a secret manager, not next to the database backup | The database holds some secrets encrypted. Without the key a dump cannot be used for them, see [What the key protects](#what-the-key-protects). Whoever has both the dump and the key has the secrets, so do not store them together. |

Also keep what you configured Tugra with, because it is not in the database:

- `TUGRA_PUBLIC_URL`. It is part of every token issuer and of every link and cookie, so a restored instance has to use the same value.
- The [configuration file](../declarative-config.md), which belongs in Git, and the secrets that it references (`${NAME}` and `${file:...}`). A missing one stops the start. The client secrets themselves are stored hashed, so the database cannot give them back.
- `TUGRA_ADMIN_*` is read only while there is no system administrator, so a restored database does not need it.

## What the key protects

Every value that Tugra has to read back is encrypted with AES-256-GCM and records the id of the key that encrypted it. The value is bound to its row, so a copy in another row does not decrypt.

| Value | Table and column | Without the key |
|---|---|---|
| Private signing keys | `signing_keys.private_key` | No token can be signed. Tokens that were issued cannot be checked once the keys are replaced. |
| TOTP secrets | `totp_factors.secret` | No second factor can be checked. Users enrol again. |
| Recovery codes | `mfa_recovery_codes.code_hash` (a keyed hash, derived from the key) | No recovery code can be checked. They go with the second factors. |
| SMTP passwords | `smtp_settings.password` | Mail cannot be sent until the password is set again. |
| Client secrets and private keys of sign-in providers (Google, Apple) | `identity_providers.client_secret`, `identity_providers.apple_key` | Sign-in with that provider does not work until the secret is saved again. |
| Bind passwords of [LDAP sign-in](../ldap-sign-in.md) | `ldap_settings.bind_password` | LDAP sign-in does not work until the password is saved again. |
| Queued emails | `email_queue.payload` | The messages that wait are gone. |
| The secret of the SMS webhook | `sms_settings.secret` | No text message can be sent until the webhook is set again. The setting is deleted after a loss of the key, and phone verification is off until then. |
| Queued text messages | `sms_queue.payload` | The messages that wait are gone. |
| Codes of phone numbers | `phone_codes.code_hash` (a keyed hash, derived from the key) | The codes that wait cannot be checked. Users ask for new ones. |
| Successors of used refresh tokens | `refresh_tokens.successor_sealed` | Nothing of lasting value: they live a few seconds. They are not in the start check. |

Everything else does not need the key and survives its loss: users, password hashes (argon2id), client secret hashes, roles, permissions, tenants, settings, session and refresh token records (stored as hashes), one-time token hashes, public signing keys and the audit log. The test `TestEveryBinaryColumnIsAccountedFor` fails when someone adds a column of bytes without deciding to which of the two groups it belongs.

Two more things come from the key but are not stored: the keys of the forms of the sign-in and sign-out pages and of the panel, and the keys of the rate limit counters. A new current key makes open forms invalid and resets the counters, which is harmless.

## Take backups

Use any PostgreSQL backup that you can restore: a logical dump with `pg_dump`, or a physical backup with archiving for point-in-time recovery. A dump is one consistent snapshot, so Tugra can keep running while it is taken. The commands for the [Docker Compose example](docker-compose.md#backups) are in its guide, and they work the same against any PostgreSQL 18:

```bash
pg_dump -Fc "$TUGRA_DATABASE_URL" > tugra-$(date +%F).dump
```

On Kubernetes, use the backup of your PostgreSQL operator. The [Helm chart](../../charts/tugra/README.md) holds no state, and its Secrets are yours to back up, with the key.

Take a dump before every upgrade and on a schedule, copy it off the host, and restore it into a scratch database now and then. A backup that was never restored is a hope.

Later dumps lose less. What you lose is whatever happened after the dump, see [After a restore](#after-a-restore).

## Restore into a new instance

1. Make an empty database and a user for it on PostgreSQL 18. Tugra does not create the database.
2. Restore the dump into it. `--no-owner` and `--no-privileges` make the tables belong to the user you restore with and leave out roles that the new server may not have. With `--single-transaction` a restore that fails changes nothing:

   ```bash
   pg_restore -d "$TUGRA_DATABASE_URL" --no-owner --no-privileges --single-transaction tugra.dump
   ```

   A dump in SQL format, such as from a managed database service, goes through `psql`:

   ```bash
   psql -v ON_ERROR_STOP=1 --single-transaction "$TUGRA_DATABASE_URL" -f tugra.sql
   ```

   For Docker Compose the same command runs in the container, see [its guide](docker-compose.md#backups).
3. Set the environment of the old instance: the same `TUGRA_PUBLIC_URL`, `TUGRA_ENCRYPTION_KEY` (the key that encrypted the dump, see [Keys and old dumps](#keys-and-old-dumps)), the configuration file with its secrets, and `TUGRA_DATABASE_URL` for the new database.
4. Use the release of the dump or a newer one. Tugra runs the migrations it lacks on start. An older release would run on a schema that it does not know.
5. Start Tugra. It runs the migrations, checks that the key fits the data, applies the configuration file and listens. Replicas take turns, as at any start.
6. Check `/readyz`, sign in as an administrator, and look at the audit log. If a user with a second factor can sign in, the key is the right one.
7. Point the name of `TUGRA_PUBLIC_URL` to the new instance and your proxy to it. Keep the old instance stopped meanwhile: two instances on two copies of the data hand out tokens that the other does not know.

## Import into an installed instance

A new installation that has started once, for example by `helm install` or `docker compose up`, has made its tables and its first administrator. A restore into that database fails with `already exists`. Empty the database first. This deletes everything in it, so check that `TUGRA_DATABASE_URL` names the database that you mean to replace.

1. Stop every Tugra instance that uses the database.
2. Empty it, as the user that owns the database:

   <!-- restore-test: empty-database -->
   ```sql
   DROP SCHEMA public CASCADE;
   CREATE SCHEMA public;
   ```

3. Follow [Restore into a new instance](#restore-into-a-new-instance) from step 2.

Do not use `pg_restore --clean` for this. A dump from an older release does not know the newer tables, so `--clean` cannot drop the tables that they depend on, and without a single transaction it leaves a database with constraints and indexes missing.

## Move to another host

A move is a backup, a restore and a change of the name, so follow the steps above with the old instance stopped before the dump: nothing is lost then. Keep `TUGRA_PUBLIC_URL`. If it must change, applications have to be told the new issuer, and tokens of the old one are not accepted any more.

## After a restore

The restored instance is the instance of the time of the dump. Check what happened since:

- **Users, passwords and rights** that changed since are as they were. A password that was changed works again with its old value, a user who was suspended or deleted is active again, and a role that was taken away is back. Look in the audit log of the old instance, if you still have it, and redo the changes.
- **Sessions and refresh tokens** that were in the dump work, if they have not expired. A session that was ended since works again, and users who signed in since have to sign in again (`invalid_grant` at the refresh). To make everybody sign in again, end every session, with the statements below.
- **Second factors** that were reset since are back. A factor that users set up since is gone, and they set it up again at the next sign-in.
- **Signing keys**: a key that was rotated since is as it was. Access tokens signed by a key that the dump lacks fail the check until they expire (minutes). If you rotated because a key leaked, rotate again, see [tokens](../tokens.md#verifying-access-tokens).
- **Emails** that waited are sent when they are due, also those that were sent already after the dump, so a message can arrive twice. Messages queued after the dump are gone: users ask again for a reset link, and an invitation is [resent](../management-api.md).
- **Links** (verification, password reset, invitations) work again, if they have not expired, also those that were used after the dump.
- **Panel sessions** of the dump have usually run out when you restore (30 minutes without use, 8 hours in all), so administrators sign in again. The panel needs nothing else.
- **The audit log** has the events up to the dump. The restore itself is not an event. Write down when you restored.

To end every session, also of the browsers and the panel, run this against the restored database while Tugra runs or before it starts:

<!-- restore-test: end-sessions -->
```sql
UPDATE sessions SET ended_at = now() WHERE ended_at IS NULL;
UPDATE sso_sessions SET ended_at = now() WHERE ended_at IS NULL;
UPDATE panel_sessions SET ended_at = now() WHERE ended_at IS NULL;
```

Access tokens that were issued stay valid for the applications that only check the signature, until they expire.

If the restore is the answer to a break-in and not to a failure, treat the keys as leaked: [rotate the encryption key](../installation.md#rotating-the-encryption-key), rotate the signing keys, and change the client secrets.

## A key that does not fit

Tugra checks the key after the migrations, before it creates the administrator, applies the configuration file or listens. Each stored value says which key encrypted it, and the check counts the values of signing keys, TOTP secrets, SMTP passwords, sign-in provider secrets and queued emails that none of the configured keys can read. If there are any, Tugra stops with exit code 1 and does not listen:

```
the database holds secrets that no configured encryption key can read (signing keys: 3, SMTP passwords: 1, queued emails: 1, TOTP secrets: 1): set the key that encrypted them as TUGRA_ENCRYPTION_KEY or in TUGRA_ENCRYPTION_DECRYPT_KEYS, see docs/guides/backup-and-restore.md
```

So a restore with a wrong key fails at the start, not at the first sign-in. The message has counts and never a value. With the Helm chart the pod crashes and restarts. The check compares key ids; it does not decrypt every value.

What to do:

- Find the key that encrypted the dump, such as the one from before a rotation, and configure it as `TUGRA_ENCRYPTION_KEY`, or as a decrypt key next to a new current key (see below).
- If no copy of the key exists, follow [The key is lost](#the-key-is-lost).

`tugra mfa reset` reads only TOTP secrets and does not run the check.

## Keys and old dumps

A dump holds the values under the key that was current when it was taken. For a dump from before a [rotation](../installation.md#rotating-the-encryption-key) that finished, the old key is needed. Two ways to restore it:

- Use the old key as `TUGRA_ENCRYPTION_KEY`. Everything works as it did.
- Use a new key as `TUGRA_ENCRYPTION_KEY` and the old key in `TUGRA_ENCRYPTION_DECRYPT_KEYS`. Tugra then re-encrypts the values with the new key, once a minute, and `tugra_encryption_values_pending` falls to `0`. After that, remove the old key, as at the end of a rotation. Keep it for as long as you keep the dump.

Keep every key as long as you keep a dump or a physical backup that needs it. During a rotation a dump taken before step 3 of the rotation needs the old key.

## The key is lost

This is the case where no copy of any key that encrypted the data exists. It is not a recovery: values that cannot be read are deleted, and the instance starts again with what does not need the key. Do it only after you have looked for the key, in the secret manager, the Kubernetes Secret, the old `.env` file and the history of your deployment.

What is lost:

- **Signing keys.** Tugra makes a new key for every tenant on demand. Applications fetch the new keys, but access tokens signed with the old keys are not accepted any more (they live minutes). Refresh tokens are stored as hashes and keep working: the next refresh gives a token signed by the new key. Everybody who holds an access token gets a new one at the next refresh or sign-in.
- **Second factors.** Every user loses theirs, and the recovery codes with them. A user signs in with the password until they set up a new one. Under the policy `required` a user without a factor sets one up at the next sign-in, so whoever has a stolen password could set it, see [Turn on MFA](../installation.md#turn-on-mfa). End the sessions, and tell the users to enrol at once.
- **SMTP passwords.** Settings from the configuration file are written again at the next start. Set the others again through the API or the panel.
- **Sign-in providers.** Settings from the configuration file are written again at the next start. Save the secrets of the others again through the API or the panel.
- **Queued emails.** Gone. Users ask for a new link.

Steps, with the old instance stopped, against the restored database:

1. Make a new key with `openssl rand -base64 32`, and back it up where the old one was.
2. Delete what cannot be read:

   <!-- restore-test: key-loss -->
   ```sql
   BEGIN;
   DELETE FROM signing_keys;
   DELETE FROM mfa_recovery_codes;
   DELETE FROM totp_factors;
   DELETE FROM email_queue;
   DELETE FROM sms_queue;
   DELETE FROM phone_codes;
   DELETE FROM sms_settings;
   UPDATE smtp_settings SET password = '' WHERE password <> ''::bytea;
   UPDATE identity_providers SET client_secret = ''::bytea, apple_key = ''::bytea, enabled = false;
   UPDATE ldap_settings SET bind_password = ''::bytea, enabled = false;
   COMMIT;
   ```

3. Start Tugra with the new key as `TUGRA_ENCRYPTION_KEY` and no decrypt key.
4. [End the sessions](#after-a-restore) of users who must enrol again, and check the sign-in of a user and of an administrator.

The statements delete every value of these kinds, also those that a key you still have could read. If you have the key of some of them, restore with that key and do not run them. The restore test runs exactly these statements on a restored dump and checks that Tugra starts, that a user signs in without a second factor, and that refresh tokens still work.

## The restore test

[scripts/restore-test.sh](../../scripts/restore-test.sh) is the proof that this guide works, and CI runs it on every pull request (the job `restore`). It needs Docker, Go, `curl`, `jq`, `openssl` and `python3`, and a PostgreSQL server:

```bash
TUGRA_RESTORE_DATABASE_URL='postgres://postgres@localhost:5432/postgres?sslmode=disable' scripts/restore-test.sh
```

It makes databases of its own and drops them. It:

1. Starts Tugra on a database, with two tenants, two users, a client, a second factor, sessions, an SMTP password and a queued email.
2. Takes a dump with `pg_dump` while Tugra runs, and restores it into three empty databases with `pg_restore`.
3. Starts Tugra on the first copy with the same key, and checks that the signing keys are the same, that a user signs in with the second factor and a new token has the old key id, that the refresh token and the management token from before the dump work, that the administrator signs in, that the audit log has the old events and the queued email is read and tried again.
4. Starts Tugra on the second copy with another key, and checks that it stops at once, with the message above, names the four kinds of secret, shows no secret and has written nothing more than the migrations.
5. On the third copy, runs the statements of [The key is lost](#the-key-is-lost) taken from this file, and checks that Tugra starts with a new key, the signing keys are new, the user signs in without a factor and the refresh token works. Then it runs the statements that end every session, and checks that a refresh token is refused.

A column that needs the key and is not in the start check makes step 4 fail, because the test makes a value of every kind. A new column of bytes also fails `TestEveryBinaryColumnIsAccountedFor` in `cmd/tugra`, until someone says what it holds.
