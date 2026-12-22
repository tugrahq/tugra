# Example login application

An application that signs users in itself for a client with a `login_url`. The protocol is described in [Custom login page](../../docs/tokens.md#custom-login-page).

This directory is Apache-2.0, like the rest of the repository (see the SPDX header of each file). Copy `customlogin.go` into your own project. It needs only the standard library.

## Try it

1. Give a client of a tenant a `login_url` and a `login_client`, for example in the configuration file:

   ```yaml
   - id: grafana
     grants: [authorization_code, refresh_token]
     redirect_uris: [https://grafana.example.com/login/generic_oauth]
     scopes: [openid, profile, email]
     login_url: http://localhost:9100/login
     login_client: backend  # a confidential client of the tenant
   ```

2. Run the application with the secret of the `login_client` and one demo account. `DEMO_SUBJECT` is the id of an existing user of the tenant.

   ```bash
   export TUGRA_ISSUER=http://localhost:8080/t/acme CLIENT_ID=backend CLIENT_SECRET=...
   export DEMO_LOGIN=demo DEMO_PASSWORD=... DEMO_SUBJECT=...
   go run ./examples/customlogin/cmd/customlogin
   ```

3. Start a sign-in at the client. The browser arrives at the application with a `login_challenge`.

A real application replaces the demo account with its own check of the user.
