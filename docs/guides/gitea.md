# Single sign-on for Gitea

Gitea signs users in through Tugra with an OpenID Connect login source. Gitea creates the account at the first sign-in from the claims of the ID token, and a Tugra role makes the user an administrator.

The first part runs both on your machine. The second part lists the settings for your own installation. Tested with Gitea 28.5.0.

## Try it on your machine

You need Docker with Compose, `curl`, `jq`, `openssl`, a browser and the free ports 18081 and 13000. Run every command in one shell, from the root of a checkout of this repository.

Tugra has to have the same address for your browser and for Gitea, which calls it from its container. The files use the name `tugra.test` for that: add the line `127.0.0.1 tugra.test` to `/etc/hosts` once.

### 1. Start Tugra and Gitea

```bash
docker build -t tugra:local .
export TUGRA_IMAGE=tugra:local
export TUGRA_ENCRYPTION_KEY="$(openssl rand -base64 32)"
export PROVISIONER_SECRET="$(openssl rand -hex 32)"
export GITEA_CLIENT_SECRET="$(openssl rand -hex 32)"

docker compose -f scripts/clients/gitea/compose.yaml up -d
until curl -sf tugra.test:18081/readyz >/dev/null && curl -sf localhost:13000/api/healthz >/dev/null; do sleep 2; done
```

The files are [compose.yaml](../../scripts/clients/gitea/compose.yaml) and [tugra.yaml](../../scripts/clients/gitea/tugra.yaml), the ones that the nightly test of this guide uses.

### 2. Add Tugra to Gitea

Gitea keeps its login sources in its database, so this is one command, as the Gitea documentation shows it:

```bash
docker compose -f scripts/clients/gitea/compose.yaml exec -T -u git gitea gitea \
  admin auth add-oauth \
  --name tugra --provider openidConnect \
  --key gitea --secret "$GITEA_CLIENT_SECRET" \
  --auto-discover-url http://tugra.test:18081/t/acme/.well-known/openid-configuration \
  --scopes openid --scopes profile --scopes email \
  --group-claim-name roles --admin-group gitea-admin
```

Gitea makes its first user an administrator, whatever the claims say. Make that user a local one now, so that the Tugra role is the only other way to be an administrator:

```bash
docker compose -f scripts/clients/gitea/compose.yaml exec -T -u git gitea gitea \
  admin user create --admin --username local-admin --email local-admin@example.com \
  --random-password --must-change-password=false
```

The password is not shown and not needed: reset it with `gitea admin user change-password` when you want to use this account.

### 3. Create a user

The client `provisioner` of `tugra.yaml` creates the user and gives it the role `gitea-admin`:

```bash
TOKEN=$(curl -s -u "provisioner:$PROVISIONER_SECRET" \
  -d grant_type=client_credentials -d audience=tugra \
  tugra.test:18081/system/oauth/token | jq -r .access_token)

export ADA_PASSWORD="$(openssl rand -base64 18)"
USER_ID=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"username\":\"ada\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"password\":\"$ADA_PASSWORD\"}" \
  tugra.test:18081/api/v1/tenants/acme/users | jq -r .id)

curl -s -X PUT -H "Authorization: Bearer $TOKEN" \
  tugra.test:18081/api/v1/tenants/acme/users/$USER_ID/roles/gitea-admin

echo "$ADA_PASSWORD"
```

### 4. Sign in

Open <http://localhost:13000/user/login> and choose the button for **tugra**. Enter `ada` and the password of the last command. You are in Gitea as the user `ada`, with the name and the address from Tugra, and **Site Administration** is in the menu of your profile. A user without the role `gitea-admin` is an ordinary user.

Choose **Sign Out**. Gitea ends its session and sends the browser to Tugra, which ends the single sign-on session: the next sign-in asks for the password again.

### 5. Remove it

```bash
docker compose -f scripts/clients/gitea/compose.yaml down -v
```

Remove the line from `/etc/hosts`. The same steps run unattended, with a scripted browser that checks both kinds of user and the sign-out, in `scripts/clients/gitea/run.py`: `scripts/clients/run.sh gitea`.

## Your own installation

Use `https` for both, with certificates that Gitea trusts. Below, Tugra is `https://id.example.com` with the tenant `acme`, and Gitea is `https://git.example.com`.

### The client in Tugra

In the [configuration file](../declarative-config.md), or with the [management API](../management-api.md):

```yaml
      - id: gitea
        name: Gitea
        secret: ${GITEA_CLIENT_SECRET}
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://git.example.com/user/oauth2/tugra/callback]
        post_logout_redirect_uris: [https://git.example.com/]
        scopes: [openid, profile, email]
```

The redirect URI is the `ROOT_URL` of Gitea, `/user/oauth2/`, the name of the login source (`tugra` below) and `/callback`. The post-logout redirect URI is the `ROOT_URL` itself, with its final slash: Gitea sends the browser to the end session endpoint of Tugra when a user signs out, and Tugra sends it back only to an address that is registered, exactly.

Create the role `gitea-admin` in the tenant and assign it to the users who are to administer Gitea.

### Gitea

The login source, with the command line of Gitea (the same as above, with your URLs):

```bash
gitea admin auth add-oauth \
  --name tugra --provider openidConnect \
  --key gitea --secret "<the client secret>" \
  --auto-discover-url https://id.example.com/t/acme/.well-known/openid-configuration \
  --scopes openid --scopes profile --scopes email \
  --group-claim-name roles --admin-group gitea-admin
```

It can be done in the web interface too: **Site Administration**, **Identity & Access**, **Authentication Sources**, with the type OAuth2 and the provider OpenID Connect. Run the command as the user of Gitea, in its container or on its host.

The settings that let only the single sign-on create accounts, as environment variables (the same names go into `app.ini` as `[service]`, `[oauth2_client]` and `[openid]`; with `app.ini`, remove the prefix and write the section and the key):

```bash
GITEA__server__ROOT_URL=https://git.example.com/
GITEA__service__ALLOW_ONLY_EXTERNAL_REGISTRATION=true
GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION=true
GITEA__oauth2_client__USERNAME=preferred_username
GITEA__oauth2_client__ACCOUNT_LINKING=disabled
GITEA__oauth2_client__UPDATE_AVATAR=false
GITEA__openid__ENABLE_OPENID_SIGNIN=false
```

`USERNAME=preferred_username` makes the user name of Gitea the username in Tugra. `ACCOUNT_LINKING=disabled` stops Gitea from linking a sign-in to an existing local account by its name or address, so nobody takes over a local account by creating a user with the same name in Tugra.

### Administrators

Gitea reads the claim `roles` (`--group-claim-name`) at every sign-in and makes the user an administrator when it holds `gitea-admin` (`--admin-group`). The ID token of Tugra carries the roles of the user in `roles` for the scope `profile`. A changed role counts from the next sign-in.

Gitea's first user is an administrator whatever the claims say. Create a local administrator before anyone signs in, as in step 2 above, and keep its password in your password manager.

### Logout

When a user signs out, Gitea ends its own session and sends the browser to the [end session endpoint](../tokens.md#end-session-endpoint) that it finds in the discovery document. Tugra ends the single sign-on session and sends the browser to `ROOT_URL`, which has to be in `post_logout_redirect_uris`. If it is missing, Tugra does not send the browser back to Gitea.

A sign-out elsewhere does not reach Gitea: its own session lasts until it ends or the user signs out of Gitea.
