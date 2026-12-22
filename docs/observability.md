# Dashboard and alerts

Tugra exports Prometheus metrics (see [Metrics](installation.md#metrics)). [examples/observability](../examples/observability) has a Grafana dashboard and Prometheus alert rules for them, so you do not have to build your own. Both were loaded once into a local Grafana and Prometheus that scraped a local Tugra, and CI checks them on every pull request (see [Checks](#checks)).

| File | What it is |
|---|---|
| [tugra-dashboard.json](../examples/observability/tugra-dashboard.json) | The Grafana dashboard. Source of truth. |
| [prometheus-rules.yaml](../examples/observability/prometheus-rules.yaml) | The alert rules, in the plain rule file format. |
| [prometheus-rules.test.yaml](../examples/observability/prometheus-rules.test.yaml) | Unit tests of the rules for `promtool test rules`. |

The [Helm chart](../charts/tugra/README.md) ships the same two files: `prometheusRule.enabled=true` creates a `PrometheusRule` (Prometheus Operator) and `grafana.dashboard.enabled=true` a ConfigMap with the label `grafana_dashboard: "1"` that the dashboard sidecar of Grafana loads. Both are off by default.

## Load the dashboard

You need Grafana 10 or newer and a Prometheus that scrapes `/metrics` of every Tugra replica (`serviceMonitor.enabled=true` in the chart, or a scrape job of your own). `/metrics` is not published by the Ingress, so scrape it inside the cluster or the network.

- **Import by ID** (once the dashboard is published, see [Publishing on grafana.com](#publishing-on-grafanacom)): in Grafana, Dashboards, New, Import, enter the ID, choose your Prometheus data source.
- **Import the file:** the same dialog, with the file `examples/observability/tugra-dashboard.json`. Or `curl` it to `/api/dashboards/import` with `{"dashboard": <file>, "inputs": [{"name": "DS_PROMETHEUS", "type": "datasource", "pluginId": "prometheus", "value": "<uid of your data source>"}]}`.
- **Sidecar:** with the chart, `grafana.dashboard.enabled=true`. Put the labels and annotations that your sidecar expects in `grafana.dashboard.labels` and `grafana.dashboard.annotations` (for example `grafana_folder`). Without the chart, put the JSON file in a ConfigMap with that label yourself.

The dashboard has three variables: `Data source` (any Prometheus), `Job` and `Instance` (the scrape job and the replicas, all of them by default). There is no tenant variable: Tugra's metrics have no tenant label, on purpose, so that the number of series stays small and no tenant name reaches the metrics. `route` shows `{tenant}` for every tenant.

## What the panels mean

| Panel | What it shows, and what to do |
|---|---|
| Replicas up | Scrape targets that answer. Fewer than you run: a replica is down or not scraped. |
| Requests per second, Server errors | All requests, and the share of 5xx answers. Server errors are mostly database errors: read the log of the replicas (Tugra logs the cause and answers only `server_error`). |
| Sign-in success, Sign-ins by outcome, Sign-in failure ratio | Password sign-ins (direct API and the sign-in page) from the audit events `user.sign_in`. Failures that rise from one hour to the next are a guessed password or a client with a wrong one. Look at the audit log ([audit.md](audit.md)) for the reason. |
| Admin panel sign-ins by outcome, Admin panel sessions started and ended | The audit events `panel.*`. Tugra has no gauge of open panel sessions, so the panel counts what started and ended. |
| Wrong second-factor codes | `user.mfa_verify`: the password was right and the code was wrong. A few are typing errors. Many for one account are somebody with the password. |
| Token endpoint requests by status, Token endpoint latency | `/oauth/token` of every tenant. 400 is a bad grant (a used or unknown code or refresh token), 401 a client that did not authenticate, 429 a rate limit. Tugra has no metric for the grant type, so refresh failures show up here as 400. |
| Refresh token and code reuse | `session.reuse_detect` and `authorization.code_reuse_detect`: a token used a second time, which ends the session. A few are a client that retried. Many can be a stolen token: look at the events for the client. |
| UserInfo requests by status | 401 is a token that does not work (expired, or the session ended). |
| Rate-limit refusals, Server errors by route | 429 and 5xx by route. A steady 429 on `sign-in` is an attack or a client that retries without a pause. |
| Requests by route, Latency p99 by route | The busiest and the slowest routes. |
| Emails by outcome | `sent`, `retried` (an attempt failed), `failed` (given up), `expired`. Tugra has no gauge of the queue length. A line of `retried` without `sent` means that the SMTP server refuses or cannot be reached: test the settings with `POST /api/v1/tenants/{tenant}/smtp/test`. |
| Database connections, Database pool in use, Waits for a connection | The pool of each replica. Waits above a few percent mean that the pool is too small: see [Database connections](sizing.md#database-connections). |
| Encryption values pending | Above 0 only during a [key rotation](installation.md#rotating-the-encryption-key), or when a key is missing. |
| Memory, CPU, Goroutines | The process. Memory rises during sign-in bursts ([sizing](sizing.md#footprint)). |

A panel that is empty is not broken: it shows what did not happen (no reuse, no 5xx, no second factor, no email yet).

## The alerts

Seven rules, in the group `tugra`. They use the selector `job=~".*tugra.*"`, which matches the job of the chart's ServiceMonitor. If your scrape job has another name, change it in the file (or add the label you use).

| Alert | Fires when | What to do |
|---|---|---|
| `TugraTargetDown` (critical) | A replica does not answer the scrape for 5 minutes. | Look at the pod: crash loop, failing probes, a network policy that blocks Prometheus. |
| `TugraDatabaseUnreachable` (critical) | The replica answers, but `tugra_encryption_values_pending` is missing for 3 minutes. Tugra leaves that metric out when the database does not answer, and `/readyz` fails with it. | Check PostgreSQL, PgBouncer and the connection string. The replica gets no traffic until it is back. |
| `TugraServerErrors` (warning) | More than 5% of the requests fail with 5xx for 10 minutes. | Read the log. Usually the database. |
| `TugraDatabasePoolSaturated` (warning) | More than 20% of the connections wait for the pool for 15 minutes. | Raise `pool_max_conns` or add replicas, or find out why the database is slow ([sizing](sizing.md#database-connections)). |
| `TugraSignInFailureSpike` (warning) | More than 0.2 failed sign-ins a second and more than half of all sign-ins fail, for 10 minutes. | A guessing attack, a client with a wrong password, or a broken identity store. The audit log says which accounts and what reason. The rate limit already locks accounts and addresses. |
| `TugraEmailDeliveryFailing` (warning) | Every email attempt of 30 minutes failed and none was sent, for 15 minutes. | Test the SMTP settings and read the log. Messages are retried for 24 hours and then dropped. |
| `TugraEncryptionValuesPending` (warning) | Stored values stay under another key for 2 hours. | During a rotation wait. Otherwise a key is missing: the log names it. Configure the old key again as `TUGRA_ENCRYPTION_DECRYPT_KEYS`. |

Alerts about the readiness of a pod itself (probes) need `kube-state-metrics`, which Tugra cannot assume: `TugraTargetDown` and `TugraDatabaseUnreachable` cover what the metrics of Tugra can tell. Add severity routes and labels in your Alertmanager; the chart takes extra labels for the `PrometheusRule` in `prometheusRule.labels` (the Operator selects rules by label).

## Checks

`scripts/observability/test.sh` runs in the `chart` job of CI and locally (it needs `jq` and Docker). It checks that:

- the dashboard is valid JSON with a uid, panel ids that are unique, an `__inputs` and a `__requires` header, and no data source that is not the variable;
- every metric that the dashboard and the rules use is in the metrics table of [installation.md](installation.md#metrics), so a renamed or removed metric breaks the build;
- `promtool check rules` and `promtool test rules` pass (the image of Prometheus is pinned in the script);
- the copies in `charts/tugra/files/` are the same files as in `examples/observability/` (copy them after a change: `cp examples/observability/prometheus-rules.yaml charts/tugra/files/prometheus-rules.yaml; cp examples/observability/tugra-dashboard.json charts/tugra/files/grafana-dashboard.json`).

`scripts/helm/test.sh` renders the chart with the rules and the dashboard on and off.

## Changing the dashboard

Edit `examples/observability/tugra-dashboard.json` (in Grafana, build the change, then Export, Export for sharing externally, and keep the `datasource` variable and the panel ids that exist). When a release changes or adds metrics, update the dashboard, raise `version`, and update the Tugra version and the changelog line in its `description`, then copy it to the chart. Panel ids and the `uid` stay, so that links and imports keep working.

## Publishing on grafana.com

Publishing needs the grafana.com account of the project, so it is a step for the owner. The dashboard in this repository stays the source of truth; the one on grafana.com is a copy of a released version, and is updated at each release that changes metrics.

1. Sign in to grafana.com with the account of the project. Open My account, then Dashboards (or `https://grafana.com/orgs/<org>/dashboards`), then Upload dashboard.
2. Upload the file `examples/observability/tugra-dashboard.json` of the release tag (`https://raw.githubusercontent.com/tugrahq/tugra/v<version>/examples/observability/tugra-dashboard.json`). Grafana.com reads the `__inputs` and `__requires` header and shows the data source input.
3. Title `Tugra`. Description: the first lines of the description in the file, the Tugra version, and the changelog. Category: Identity, or Other. Tags: `tugra`, `identity`, `oidc`, `prometheus`. Add one or two screenshots.
4. Publish. Grafana.com shows the dashboard ID. Put it in the places that name it: the section above (**Import by ID**), [installation.md](installation.md#metrics) and the [chart README](../charts/tugra/README.md#metrics-dashboard-and-alerts).
5. For a new release that changes the dashboard: open the dashboard page on grafana.com, Revisions, Upload revision, upload the file of the tag, and write the changelog line. The ID stays the same.
6. Check once from a clean Grafana: Dashboards, New, Import, enter the ID, pick the Prometheus data source, and see data from a Tugra that Prometheus scrapes.
