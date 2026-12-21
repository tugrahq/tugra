# Single sign-on for Grafana

Grafana signs users in through Tugra with OpenID Connect, using its `generic_oauth` login. A user's Tugra roles decide the Grafana role.

The first part runs both on your machine. The second part lists the settings for your own installation. Tested with Grafana 13.4.0.

## Try it on your machine

You need Docker with Compose, `curl`, `jq`, `openssl`, a browser and the free ports 8080 and 3000. Run every command in one shell, from the root of a checkout of this repository.

### 1. Start Tugra and Grafana

```bash
export TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export PROVISIONER_SECRET="$(openssl rand -hex 32)"
export GRAFANA_CLIENT_SECRET="$(openssl rand -hex 32)"
export GRAFANA_ADMIN_PASSWORD="$(openssl rand -hex 16)"

docker compose -f examples/grafana/compose.yaml up -d --build
until curl -sf localhost:8080/readyz >/dev/null && curl -sf localhost:3000/api/health >/dev/null; do sleep 2; done
```

The files are [compose.yaml](../../examples/grafana/compose.yaml) and [tugra.yaml](../../examples/grafana/tugra.yaml). `GRAFANA_ADMIN_PASSWORD` is the password of Grafana's own `admin` account, which stays usable when single sign-on does not work.

### 2. Create a user

The client `provisioner` of `tugra.yaml` creates the user and gives it the role `grafana-admin`:

```bash
TOKEN=$(curl -s -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  localhost:8080/system/oauth/token | jq -r .access_token)

export ADA_PASSWORD="$(openssl rand -base64 18)"
USER_ID=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"ada\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"password\":\"$ADA_PASSWORD\"}" \
  localhost:8080/api/v1/tenants/acme/users | jq -r .id)

curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
  localhost:8080/api/v1/tenants/acme/users/$USER_ID/roles/grafana-admin

echo "$ADA_PASSWORD"
```

### 3. Sign in

Open <http://localhost:3000>, choose **Sign in with Tugra**, and enter `ada` and the password of the last command. You are in Grafana as **Admin**. A user with the role `grafana-editor` is an Editor, any other user a Viewer.

Choose **Sign out** in the menu of your profile. Grafana and Tugra both end the session: the next sign-in asks for the password again.

### 4. Remove it

```bash
docker compose -f examples/grafana/compose.yaml down -v
```

The same steps run unattended, with a scripted browser that checks each role and the sign-out, in `scripts/guides/grafana.sh`.

## Your own installation

Use `https` for both. Below, Tugra is `https://id.example.com` with the tenant `acme`, and Grafana is `https://grafana.example.com`.

### The client in Tugra

In the [configuration file](../declarative-config.md), or with the [management API](../management-api.md):

```yaml
      - id: grafana
        name: Grafana
        secret: ${GRAFANA_CLIENT_SECRET}
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://grafana.example.com/login/generic_oauth]
        post_logout_redirect_uris: [https://grafana.example.com/login]
        scopes: [openid, profile, email, offline_access]
```

The redirect URI is the root URL of Grafana and `/login/generic_oauth`. `profile` carries the `roles` claim, `email` the address that Grafana needs, and `offline_access` with the `refresh_token` grant gives Grafana a refresh token.

Create the roles `grafana-admin` and `grafana-editor` in the tenant and assign them to users. Every user needs an email address: Grafana refuses a sign-in without one.

### Grafana

As environment variables of a shell. The same settings can go into the section `[auth.generic_oauth]` of `grafana.ini`. The backslashes before the backticks in the role path are for the shell only: leave them out in `grafana.ini`, an env file or a manifest.

```bash
GF_SERVER_ROOT_URL=https://grafana.example.com
GF_AUTH_GENERIC_OAUTH_ENABLED=true
GF_AUTH_GENERIC_OAUTH_NAME=Tugra
GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=<the client secret>
GF_AUTH_GENERIC_OAUTH_SCOPES="openid profile email offline_access"
GF_AUTH_GENERIC_OAUTH_AUTH_URL=https://id.example.com/t/acme/authorize
GF_AUTH_GENERIC_OAUTH_TOKEN_URL=https://id.example.com/t/acme/oauth/token
GF_AUTH_GENERIC_OAUTH_API_URL=https://id.example.com/t/acme/userinfo
GF_AUTH_GENERIC_OAUTH_VALIDATE_ID_TOKEN=true
GF_AUTH_GENERIC_OAUTH_JWK_SET_URL=https://id.example.com/t/acme/.well-known/jwks.json
GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
GF_AUTH_GENERIC_OAUTH_USE_REFRESH_TOKEN=true
GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=preferred_username
GF_AUTH_GENERIC_OAUTH_NAME_ATTRIBUTE_PATH=name
GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH="contains(not_null(roles, \`[]\`), 'grafana-admin') && 'Admin' || contains(not_null(roles, \`[]\`), 'grafana-editor') && 'Editor' || 'Viewer'"
GF_AUTH_SIGNOUT_REDIRECT_URL="https://id.example.com/t/acme/logout?post_logout_redirect_uri=https%3A%2F%2Fgrafana.example.com%2Flogin"
```

### Roles

The ID token and UserInfo carry the Tugra roles of the user in the claim `roles`. The role path above maps them to `Admin`, `Editor` or `Viewer`. `not_null` is needed because Tugra leaves the claim out for a user without roles. To refuse users without one of your roles, remove `|| 'Viewer'` and set `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true`.

Grafana sets the role at sign-in, so a changed role counts from the next sign-in.

### Logout

Grafana sends the browser to `GF_AUTH_SIGNOUT_REDIRECT_URL` and adds `id_token_hint`, so the [end session endpoint](../tokens.md#end-session-endpoint) of Tugra ends the single sign-on session without a question and sends the browser back to `post_logout_redirect_uri`. That address has to be one of the client's `post_logout_redirect_uris`, exactly.

A sign-out elsewhere, at another application or by an administrator, does not reach Grafana at once. Grafana notices when it next refreshes its token, within about 10 minutes, and asks for a new sign-in. A single sign-on session that only ran out does not end the Grafana session, because of `offline_access`, see [Sessions and sign-out](../tokens.md#sessions-and-sign-out).
