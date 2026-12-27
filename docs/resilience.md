# What happens when things go wrong

What Tugra does when PostgreSQL stops, when a mail server hangs, when the process is killed in the middle of a sign-in, when replicas are restarted one after the other, and when more sign-ins arrive than it can serve. Every statement below is checked by a test that runs against the real binary and a real PostgreSQL every night, and fails if the behaviour changes. A line that says "not guaranteed" is a limit that you should plan for.

The tests are in [internal/resilience](../internal/resilience). Run them locally with Docker and Go (about 2 minutes):

```sh
scripts/resilience/run.sh                         # all of them
scripts/resilience/run.sh TestKillDuringRefresh   # one, or those whose name matches
```

They start PostgreSQL and [Toxiproxy](https://github.com/Shopify/toxiproxy) (pinned) in containers, build the binary from your checkout, and put Toxiproxy between Tugra and PostgreSQL or the mail server. A kill is a real `SIGKILL`. The job `resilience` of [nightly.yml](../.github/workflows/nightly.yml) runs them every night; a failure opens one issue labelled `nightly-failure`.

## PostgreSQL

| Situation | What Tugra does | Test |
|---|---|---|
| PostgreSQL stops or refuses connections (10 s in the test) | Every request that needs the database answers at once with `500 server_error` (a `503` from `/readyz`). No request hangs, none gets a wrong `401`, no panic. A sign-in or token is never issued. | `TestPostgreSQLStopsAndReturns` |
| PostgreSQL comes back | The same process serves again, with no restart. The first request after the database is back works; `/readyz` answers `200` within a second. | same |
| PostgreSQL stops answering and keeps the connection open (a firewall that drops packets, a failover in progress) | A request waits for the database at most **25 seconds** (`requestTimeout` in `internal/server`), then answers `500 server_error`. `/readyz` answers `503` after 2 seconds. When the database answers again, the pool gives working connections again, without a restart. | `TestPostgreSQLStallsAndReturns` |

Without this limit, a database that stops answering without closing the connection would hold the requests for ever, use up the pool and keep the process from stopping on `SIGTERM` (the first run of this test found it). The 25 seconds are shorter than the write timeout of the server (30 seconds), so that the error can still be sent.

**Not guaranteed:** a request that has changed the database before the failure is not undone, and a client that gets a `500` does not know whether its change happened. A sign-in that fails with `500` may have started a session whose tokens the client never saw (it expires like any session). `/readyz` has a connection of its own, so a replica whose pool of requests is busy stays ready while the database answers (`TestReadyzStaysReadyWhenThePoolIsBusy`).

## Mail

Sign-in, token and every other request never wait for a mail server. A request that sends mail (a password reset, an invitation, an email verification, a security notice) writes the message to the table `email_queue` and answers; replicas send from the queue.

| Situation | What Tugra does | Test |
|---|---|---|
| The mail server is slow | Requests are answered as fast as without mail (the test sends mail at the same time and checks the time of each request). The messages arrive, late. | `TestMailServerSlowOrHanging` |
| The mail server accepts connections and never answers | Sign-in and the token endpoint answer as fast as ever. One attempt ends after 20 seconds. The message stays in the queue with the number of attempts and the time of the next one (30 seconds, 2 minutes, 10 minutes, 30 minutes, 2 hours), and is sent when the server is back. No message is lost, none is sent twice that was not cut off. | same |

**Not guaranteed:** a message is sent at least once and not exactly once: a process that dies after the server accepted a message and before it wrote that down sends it again after the lease of one minute. A message is dropped when its link has expired, at the latest after 24 hours, or after the sixth failed attempt.

## A process that is killed (`kill -9`, OOM, node failure)

| In the middle of | After the restart | Test |
|---|---|---|
| a sign-in (direct API) | No session without a refresh token. No sign-in event without its session, and none twice. Every token that a client received works. | `TestKillDuringSignIn` |
| a refresh | A client that did not get an answer sends its refresh token again and gets the new token that the first request made, the same one every time (this is the 10 second grace period of [rotation](tokens.md)). The session is not ended, the reuse detection does not fire, and the session holds exactly one refresh token that works. | `TestKillDuringRefresh` |
| the exchange of an authorization code | A code gives tokens once, whether the client tries again or somebody replays it. | `TestKillDuringCodeExchange` |

**Not guaranteed:**

- The audit event of a sign-in is written after its session. A kill between the two leaves a session without an event, and no tokens went to the client, so the person was not signed in. An event is never written for a session that does not exist, and never twice.
- A code that was used up by a request whose answer was lost cannot be used again. The person signs in again. The same holds for the sign-in of the direct API: a client that lost the answer signs in again.
- A client that lost the answer to a refresh and retries after more than 10 seconds presents a token that was replaced already. Tugra takes this for a stolen token and ends the session (`session.reuse_detect`). Retry at once, or sign in again.

## Replicas and rolling updates

| Situation | What Tugra does | Test |
|---|---|---|
| Two instances restart one after the other (`SIGTERM`, then the start) while clients refresh through both | No refresh fails, no session ends, no reuse is detected. Each instance stops with exit code 0 within 15 seconds. | `TestRollingRestartOfTwoInstances` |
| The first tokens of a tenant are issued by two instances at the same moment | One signing key. Both publish the same keys (`jwks.json`), before and after the restarts, and a token that one signed is verified with the keys of the other. | same |

## Limits

| Situation | What Tugra does | Test |
|---|---|---|
| 100 wrong passwords for one account at the same moment, each from another address, on one or several replicas | At most 50 get `401 invalid_credentials`, the others `429 too_many_attempts` with `Retry-After`. The right password from another address is refused too until the lockout ends. Other accounts are not affected. | `TestConcurrentWrongPasswordsHitTheLimit` |
| 15 wrong passwords for one account from one address at the same moment | At most 5 get `401 invalid_credentials`, the others `429`. Only that address is locked: the right password from another address signs in. | `TestConcurrentWrongPasswordsOfOneAddressLockOnlyThatAddress` |
| 250 sign-ins at the same moment (more than the pool of connections, a database 10 ms away, and at most 4 password hashes at once) | They queue in the order of arrival, and the first ones are served in full speed. Every one gets `200`, `429`, `500` or `503`, none hangs longer than the request limit, at least some get `200`, the process does not crash, and the goroutines go back to the number before. The next sign-in is as fast as before. | `TestSignInFloodOverASlowDatabase` |

**Not guaranteed:**

- Tugra does not refuse requests early. At most twice as many requests as the pool has connections run at the same moment (`/healthz`, `/readyz` and `/metrics` never wait), and the others wait in line in the order of their arrival. When requests arrive faster than the database and the hash can serve them, the ones at the front are served and past 25 seconds the ones at the back get `503 busy` (while waiting) or `500` (when their time ended while they ran). Without the line all requests moved forward together and all of them ended at the limit with nothing served. Scale with replicas (see [sizing](sizing.md)), not with patience.
- The limit counts attempts when they start and gives them back when the password was right. So at most 5 sign-ins of one account can be running at the same moment, and the others get `429 too_many_attempts` at once even if the password is right (20 requests at once: 5 work, 15 are refused; the account works again afterwards, it is not locked). This is on purpose and stays: see [parallel sign-ins of one account](tokens.md#rate-limiting). A service that signs in one account with many parallel requests should use the `client_credentials` grant, or sign in once and keep the tokens.

## Load trend and soak

Two more nightly jobs watch the speed and the memory. They use the benchmark of [sizing](sizing.md) (`scripts/bench`), not a second load generator.

- **`load-trend`** sends sign-in, token, code exchange, refresh, UserInfo and management API read requests at a fixed small load (4 workers, 15 seconds each) and writes the requests per second and the median and 99th percentile latency to the artifact `load-trend` (30 days) and to the summary of the job. It fails when a request fails or when a scenario has more than 3 times the median latency, or less than a third of the requests per second, of the last green run on `main`. A run that fails does not replace the numbers, so a regression keeps failing until it is fixed. **The runners are shared and noisy, so the job watches the trend, not absolute numbers:** a difference of 30% is noise, a difference of 3 times is not. For numbers to plan with, run the benchmark on your hardware.
- **`soak`** runs on Sundays (and by hand with `gh workflow run nightly.yml -f soak=true`). It sends a constant small load of every scenario for 30 minutes against the image with the 256 MiB limit of the chart, reads `/metrics` every 15 seconds, and fails when the median of the last third of the readings is above the first third (after a warm-up of a fifth) by more than 50% plus 30 MiB for memory, 25% plus 20 for goroutines and file descriptors, or when a request fails. The readings are the artifact `soak-readings`. Locally: `SOAK=1 SOAK_MINUTES=5 scripts/bench/run.sh`.
