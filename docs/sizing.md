# Sizing and benchmark

How big Tugra is, how fast it answers, and how many replicas and database connections a load needs. Every number comes from [scripts/bench](../scripts/bench), which you can run yourself (see [Reproduce it](#reproduce-it)). Numbers from one machine are a guide, not a promise: run the benchmark on your own hardware before you decide.

## Footprint

Measured with the image built from this repository (commit `1deed0a`, 2026-12-22), Tugra pinned to 2 cores:

| | |
|---|---:|
| Image size (uncompressed) | 22.8 MB |
| Start time, empty database (includes migrations) | 0.4 to 0.8 s |
| Start time, migrated database | 0.3 s |
| Memory (RSS) idle | 20 MiB |
| Memory (RSS) after a load, back to idle | 28 to 30 MiB |
| Memory (RSS) peak under a sign-in burst, 2 cores | 120 to 160 MiB |

The image holds one static binary and nothing else. The start time is from `docker run` until `/readyz` answers.

The peak is high compared with the idle value because of password hashing. Each hash needs 19 MiB for a few milliseconds, as many hashes run at once as Tugra has CPUs (`GOMAXPROCS`), and the Go garbage collector lets the garbage of finished hashes pile up before it runs. So the peak depends on the number of CPUs that the process sees:

| CPUs | Peak RSS under 32 concurrent sign-ins |
|---:|---:|
| 2 | 120 to 160 MiB |
| 4 | 215 MiB |
| 8 | 389 MiB |
| 16 | more than 256 MiB: the container was killed by its 256 MiB limit |

Plan the memory limit as about 60 MiB plus 45 MiB per CPU, and **give Tugra a CPU limit** (Go 1.25 and later set `GOMAXPROCS` from the limit of the container, which also caps the hashes that run at once). Without a CPU limit, a pod on a large node sees all the cores of the node, and a burst of sign-ins can use more memory than the limit of the [Helm chart](../charts/tugra/README.md) (256 Mi) allows. Setting `GOMEMLIMIT` to about 80% of the memory limit makes the collector run earlier: with 8 cores and `GOMEMLIMIT=200MiB` the peak was 220 MiB instead of 389 MiB, with the same sign-in rate.

## Throughput and latency

One Tugra process on 2 cores, PostgreSQL 18 on 2 other cores, 256 users, a load generator on the remaining cores, 10 seconds per run after a 2 second warm-up. The first row of each pair is one worker that sends the next request when the last one is answered (the latency of an idle server). The second has 16 workers (the server at its limit). Median of three runs. The range between runs is in the last column; one of the three runs was disturbed by other work on the machine and is the low end.

| Endpoint | Workers | Requests/s | p50 ms | p99 ms | Range of requests/s |
|---|---:|---:|---:|---:|---|
| Password sign-in (direct API) | 1 | 31 | 31 | 44 | 23 to 33 |
| | 16 | 54 | 292 | 374 | 48 to 56 |
| Token endpoint, client credentials | 1 | 304 | 2.4 | 5.9 | 162 to 445 |
| | 16 | 702 | 22 | 37 | 201 to 716 |
| Authorize with a session cookie, then code exchange | 1 | 126 | 7.1 | 22 | 37 to 133 |
| | 16 | 76 | 207 | 320 | 75 to 104 |
| Refresh token (rotates the token) | 1 | 138 | 7.1 | 9.5 | 106 to 142 |
| | 16 | 202 | 78 | 102 | 200 to 208 |
| UserInfo | 1 | 1758 | 0.5 | 1.2 | 1716 to 1793 |
| | 16 | 3880 | 3.9 | 6.5 | 3729 to 3887 |
| Public keys (JWKS) | 1 | 8527 | 0.1 | 0.3 | 7704 to 9008 |
| | 16 | 26408 | 0.5 | 1.6 | 25859 to 27385 |

The code row counts a pair (authorize and exchange), and the latency is that of the pair. No request failed in any run.

How to read it:

- **Sign-in is the expensive call**, because it hashes the password with argon2id (one hash takes 18 ms of a core). With 2 cores, 54 sign-ins a second is the limit; about 35 a second keeps the p99 under 100 ms. Everything else is much cheaper.
- **Verifying an access token costs Tugra nothing.** An application checks the signature with the public keys of the tenant (see [Verifying access tokens](tokens.md#verifying-access-tokens)). There is no introspection endpoint. In the benchmark, checking an RS256 token (signature, issuer and expiry) took 39 to 44 µs on one core, about 23,000 tokens a second per core, in Go with `go-jose`. The application fetches the keys now and then, 26,000 times a second at most from one Tugra on 2 cores.
- **The code exchange and the refresh do not get faster with more workers.** They write to PostgreSQL (sessions, tokens, counters of the rate limits), and one Tugra uses only 4 connections on 2 cores (see below). I did not find out which write limits them. More replicas add connections.
- A database on other hardware changes these numbers. Here it ran on the same host, so a network round trip is not in them.

## Cost of the password hash

The cost of the hash is fixed in the code (argon2id, 19 MiB, 2 passes, 1 lane, the OWASP minimum) and cannot be set. Tugra checks a stored hash with the cost that the hash itself names, so a user whose hash was made with another cost signs in with that cost. The benchmark uses this to show what a higher cost would do: it replaces the hashes of all test users and restarts Tugra for each line (2 cores, 16 workers).

| Memory | Passes | Sign-in p50 ms (1 worker) | Sign-ins/s | Sign-in p99 ms | Tugra RSS peak MiB |
|---:|---:|---:|---:|---:|---:|
| 19 MiB (default) | 2 | 30 | 55 | 385 | 138 |
| 19 MiB | 3 | 31 | 40 | 603 | 119 |
| 46 MiB | 1 | 28 | 45 | 462 | 253 |
| 64 MiB | 3 | 104 | 12 | 1465 | 343 |
| 128 MiB | 3 | 190 | 5 | 3548 | 527 |

The same hashes, timed alone, on a machine with 2 workers: 17.5 ms and 91 per second at the default; 28 ms at 19 MiB and 3 passes; 48 ms at 46 MiB and 2 passes; 97 ms at 64 MiB and 3 passes; 193 ms at 128 MiB and 3 passes (`bench hash`). The cost grows about with memory times passes, and memory under load grows with the memory of the hash times the number of CPUs.

## How many replicas

The table counts replicas with 2 CPUs and 256 MiB (Tugra) and plans for 70% of the limit, so that a burst does not make the latency jump. Use at least 2 replicas for availability whatever the rate. It assumes that the load is only that call; a real load is a mix, so add the lines of the calls you use.

| Calls per second | Replicas of 2 CPUs |
|---|---:|
| 10 password sign-ins | 2 (1 would carry it) |
| 50 password sign-ins | 2 |
| 100 password sign-ins | 3 |
| 250 password sign-ins | 7 |
| 500 password sign-ins | 14 |
| 100 refreshes | 2 (1 would carry it) |
| 500 refreshes | 4 |
| 1000 refreshes | 8 |
| 100 code exchanges (with their authorizations) | 2 |
| 500 code exchanges | 10 |
| 2000 UserInfo calls | 2 (1 would carry it) |
| 5000 UserInfo calls | 2 |

Sign-in scales with the cores: with 32 workers, 4 cores gave 103 sign-ins a second and 8 cores 185 (2 cores: 54). So fewer, larger replicas work as well; the memory limit above grows with the cores.

Most applications sign users in rarely and verify tokens locally, and for them one or two small replicas are enough. The load of a user who is signed in comes from refreshes (every access token lifetime, at most 10 minutes) and from UserInfo, if the application uses it.

## Database connections

Each Tugra process holds a pool of connections. The pool has the default size of the driver, the larger of 4 and the number of CPUs that the process sees. The most that one Tugra on 2 cores used in the benchmark was 5 (4 in the pool, and one more at times). Plan:

```
connections = replicas × max(4, CPUs per replica) + 1 per replica
```

PostgreSQL allows 100 by default (`max_connections`), and some of that is kept for administrators. A rolling update runs old and new replicas at the same time, so count the replicas of both. With a pooler such as PgBouncer in transaction mode in front, Tugra's own pool can be small. Tugra takes the size from the connection string: add `pool_max_conns=<n>` to `TUGRA_DATABASE_URL` to change it.

Tugra does not keep a connection open for each request. A request that waits for the database waits for a free connection of the pool, so too small a pool shows up as latency, not as errors.

## Reproduce it

You need Docker, Go (the version in `go.mod`), `openssl`, `curl` and a Linux machine:

```bash
scripts/bench/run.sh
```

It builds the image of the checkout (or measures `TUGRA_IMAGE`), starts PostgreSQL and Tugra in containers with fixed CPU and memory limits, creates 256 users, runs every scenario at 1 and 16 workers, measures memory from `/proc`, and prints a Markdown report, about 6 minutes in all. With 8 or more cores, Tugra and PostgreSQL are pinned to two cores each, so that Go sees 2 CPUs as on a 2 vCPU machine, and the load runs on the others. With fewer cores, they get a limit of 2 CPUs and share the machine with the load generator, which makes the numbers lower and less steady. Every secret is made for the run, and everything the script started is removed at the end. The settings (cores, memory, duration, concurrency) are listed at the top of the script.

`DURATION=5s SKIP_COST=1 scripts/bench/run.sh` is a quick run. The program in `scripts/bench` is also useful alone: `bench hash` times the hash costs without Tugra, and `bench verify` times the checking of a token.

The CI job `bench` runs it every week and by hand (`gh workflow run ci.yml`) and prints the report in the job summary. It has no limit that fails the job, and it is not a required check. GitHub runners are shared and have 4 vCPUs, so compare the reports of CI with each other, not with the table above.

## What was measured, and what was not

- **Machine of the numbers above:** 20 cores (13th Gen Intel Core i7-13700H), 62 GiB memory, Linux 7.0, Docker 29, on a computer that other people and builds were using at the same time. The load average was between 5 and 9 during the runs, so the numbers are noisy, and the range column shows how much. Tugra and PostgreSQL ran on pinned cores, but the memory bus, the caches and the disk were shared.
- Tugra ran with a 512 MiB limit, PostgreSQL with 1 GiB and its default settings (including `fsync`), on the local disk of the host (its type was not checked).
- The load generator ran on the same host, over the loopback interface. A real network adds its round trip to each latency and may limit throughput.
- One tenant, 256 users, one set of clients. The tables of Tugra were small. Behavior with millions of users, a large audit log or many tenants is not measured. Each request that needs a user is by id or by email, which are indexed, so a large table should change latency by little, but this is not checked.
- The CPU use of PostgreSQL was not measured separately. It was not the first thing to limit on this machine, but I did not prove that.
- No second factor, no email, no browser rendering. Pages (sign-in page, account page) were used once per user to open the session, and are not measured.
