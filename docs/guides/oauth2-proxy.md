# Single sign-on with oauth2-proxy

oauth2-proxy puts a Tugra sign-in in front of an application that has none. It runs as a reverse proxy, or as an authentication check for nginx, Traefik or another proxy (`/oauth2/auth` answers `202` or `401`). A user's Tugra roles become the groups that oauth2-proxy allows, and it passes the user, the email address and the groups to the application in headers.

The first part runs both on your machine. The second part lists the settings for your own installation. Tested with oauth2-proxy 7.15.6.

## Try it on your machine

You need Docker with Compose, `curl`, `jq`, `openssl`, a browser and the free ports 18082 and 14180. Run every command in one shell, from the root of a checkout of this repository.

Tugra has to have the same address for your browser and for oauth2-proxy, which calls it from its container. The files use the name `tugra.test` for that: add the line `127.0.0.1 tugra.test` to `/etc/hosts` once.

### 1. Start Tugra and oauth2-proxy

```bash
docker build -t tugra:local .
export TUGRA_IMAGE=tugra:local
export TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export PROVISIONER_SECRET="$(openssl rand -hex 32)"
export PROXY_CLIENT_SECRET="$(openssl rand -hex 32)"
export COOKIE_SECRET="$(openssl rand -hex 16)"

docker compose -f scripts/clients/oauth2-proxy/compose.yaml up -d
until curl -sf tugra.test:18082/readyz >/dev/null && curl -sf localhost:14180/ping >/dev/null; do sleep 2; done
```

The files are [compose.yaml](../../scripts/clients/oauth2-proxy/compose.yaml) and [tugra.yaml](../../scripts/clients/oauth2-proxy/tugra.yaml), the ones that the nightly test of this guide uses. The proxy has no application behind it (`static://200`): you look at the headers that it would pass on.

### 2. Create a user

The client `provisioner` of `tugra.yaml` creates the user, gives it the role `proxy-user` and marks its email address as verified. oauth2-proxy refuses an address that is not verified, see [Your own installation](#email-addresses).

```bash
TOKEN=$(curl -s -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  tugra.test:18082/system/oauth/token | jq -r .access_token)

export ADA_PASSWORD="$(openssl rand -base64 18)"
USER_ID=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"ada\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"password\":\"$ADA_PASSWORD\"}" \
  tugra.test:18082/api/v1/tenants/acme/users | jq -r .id)

curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
  tugra.test:18082/api/v1/tenants/acme/users/$USER_ID/roles/proxy-user
curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
  tugra.test:18082/api/v1/tenants/acme/users/$USER_ID/email-verified

echo "$ADA_PASSWORD"
```

### 3. Sign in

Open <http://localhost:14180/oauth2/auth>: without a sign-in it answers `401`. Open <http://localhost:14180/oauth2/start?rd=%2Fprotected>, enter `ada` and the password of the last command. The proxy sends you to `/protected` and answers `200`. Open `/oauth2/auth` again: it answers `202`, and its headers `X-Auth-Request-User`, `X-Auth-Request-Email` (`ada@example.com`) and `X-Auth-Request-Groups` (with `proxy-user`) are what an application behind the proxy receives. A user without the role `proxy-user` gets `403`.

Open <http://localhost:14180/oauth2/sign_out>. The proxy ends its own session and the session of Tugra, and the browser lands on the sign-in page of Tugra, which asks for the password again.

### 4. Remove it

```bash
docker compose -f scripts/clients/oauth2-proxy/compose.yaml down -v
```

Remove the line from `/etc/hosts`. The same steps run unattended, with a scripted browser that checks the headers, the refusal and the sign-out, in `scripts/clients/oauth2-proxy/run.py`: `scripts/clients/run.sh oauth2-proxy`.

## Your own installation

Use `https` for both, with certificates that oauth2-proxy trusts. Below, Tugra is `https://id.example.com` with the tenant `acme`, and the application is `https://app.example.com`, which oauth2-proxy protects.

### The client in Tugra

In the [configuration file](../declarative-config.md), or with the [management API](../management-api.md):

```yaml
      - id: proxy
        name: oauth2-proxy
        secret: ${PROXY_CLIENT_SECRET}
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://app.example.com/oauth2/callback]
        post_logout_redirect_uris: [https://app.example.com/signed-out]
        scopes: [openid, profile, email]
```

The redirect URI is the address of oauth2-proxy and `/oauth2/callback`. The post-logout redirect URI is the page where the user lands after the sign-out: it has to be registered exactly, and the proxy must not ask for a sign-in there (`skip_auth_routes` below).

Create the role `proxy-user` in the tenant and assign it to the users who may use the application.

### oauth2-proxy

As environment variables. The same settings are options of the command line (`--provider=oidc`, `--oidc-issuer-url=...`) or keys of the configuration file.

```bash
OAUTH2_PROXY_PROVIDER=oidc
OAUTH2_PROXY_OIDC_ISSUER_URL=https://id.example.com/t/acme
OAUTH2_PROXY_CLIENT_ID=proxy
OAUTH2_PROXY_CLIENT_SECRET=<the client secret>
OAUTH2_PROXY_COOKIE_SECRET=<32 random characters>
OAUTH2_PROXY_REDIRECT_URL=https://app.example.com/oauth2/callback
OAUTH2_PROXY_HTTP_ADDRESS=0.0.0.0:14180
OAUTH2_PROXY_SCOPE="openid profile email"
OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256
OAUTH2_PROXY_OIDC_GROUPS_CLAIM=roles
OAUTH2_PROXY_ALLOWED_GROUPS=proxy-user
OAUTH2_PROXY_EMAIL_DOMAINS="*"
OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true
OAUTH2_PROXY_SET_XAUTHREQUEST=true
OAUTH2_PROXY_WHITELIST_DOMAINS=id.example.com
OAUTH2_PROXY_BACKEND_LOGOUT_URL="https://id.example.com/t/acme/logout?id_token_hint={id_token}"
```

Add `OAUTH2_PROXY_UPSTREAMS` (the application, for example `http://app:8080`) when oauth2-proxy is the reverse proxy, and `OAUTH2_PROXY_SKIP_AUTH_ROUTES=^/signed-out$` for the page of `post_logout_redirect_uris`. `COOKIE_SECRET` is 16, 24 or 32 bytes of text, for example `openssl rand -hex 16`. The cookie is `Secure` by default: that is why Tugra and the application need `https`.

### Roles

The ID token carries the Tugra roles of the user in the claim `roles` for the scope `profile`. `OIDC_GROUPS_CLAIM=roles` makes them the groups of oauth2-proxy, `ALLOWED_GROUPS` lets in only users with one of them, and the groups go to the application in `X-Auth-Request-Groups`. A user without the role gets `403`. A changed role counts when the session of the proxy is renewed, at the latest at the next sign-in.

### Email addresses

oauth2-proxy refuses a user whose ID token says `email_verified: false` (`email in id_token ... isn't verified`). A user created through the API starts unverified. Do one of these:

- mark an address that was verified elsewhere: `PUT /api/v1/tenants/acme/users/{user}/email-verified`, as in step 2;
- let the user verify it with the link that Tugra sends, see [Email verification](../tokens.md#email-verification);
- or accept unverified addresses knowingly, with `OAUTH2_PROXY_INSECURE_OIDC_ALLOW_UNVERIFIED_EMAIL=true`. Do that only when you do not use the address as proof of who the user is.

### Logout

`/oauth2/sign_out` ends the session of the proxy only. To end the session of Tugra too, the proxy has to call the [end session endpoint](../tokens.md#end-session-endpoint) with the ID token as `id_token_hint`. That is what `OAUTH2_PROXY_BACKEND_LOGOUT_URL` with `{id_token}` does, from the proxy itself: the `rd` parameter of `/oauth2/sign_out` cannot carry the hint, because the browser would have to know the ID token.

Without the backend logout URL the user is signed out of the application but not of Tugra, and the next sign-in does not ask for the password. For the browser to end up on a page of yours, send it to the end session endpoint with `rd`, and `post_logout_redirect_uri`, which has to be registered:

```text
https://app.example.com/oauth2/sign_out?rd=https%3A%2F%2Fid.example.com%2Ft%2Facme%2Flogout%3Fclient_id%3Dproxy%26post_logout_redirect_uri%3Dhttps%253A%252F%252Fapp.example.com%252Fsigned-out
```

The host of `rd` has to be in `OAUTH2_PROXY_WHITELIST_DOMAINS`. A sign-out elsewhere does not reach the proxy at once: its session lasts until it ends or the user signs out of the proxy.
