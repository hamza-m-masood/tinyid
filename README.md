# goidc

A lightweight, single-binary OpenID Connect (OIDC) Identity Provider written in Go with minimal dependencies, designed to authenticate Camunda 8 clusters (and any standard OIDC relying party) without Keycloak.

## Features

- **Discovery & JWKS**: `/.well-known/openid-configuration`, `/.well-known/jwks.json` with deterministic RFC 7638 SHA-256 `kid`s and RS256 signing.
- **Grants**:
  - `authorization_code` with PKCE (`S256`), single-use short-lived codes, confidential (`client_secret_basic`, `client_secret_post`) and public (`none`, mandatory PKCE) clients.
  - `refresh_token` (`offline_access`) with rotation, scope narrowing, and whole-family replay revocation (RFC 6749 §10.4).
  - `client_credentials` M2M tokens for Zeebe clients and Connectors (no user `sub`, carries `client_id` and configured/requested `aud`).
- **JWT Access Tokens (RFC 9068)**: signed RS256 JWTs with per-client `aud` (including multi-audience clients such as Web Modeler's split `clientApiAudience` / `publicApiAudience`), `preferred_username`, `email`, `groups`, custom `claims`, and multi-tenancy `tenantMappings`.
- **Session & Token Lifecycle**: `/login` (constant-time bcrypt, per-IP rate limiting & per-username lockout), `/logout` (OIDC RP-Initiated Logout 1.0), `/userinfo`, `/revoke` (RFC 7009), `/introspect` (RFC 7662).
- **Operations**: CORS on browser-callable endpoints, structured JSON request & audit logs, key rotation (`verificationKeys` or multi-PEM Secret), `/healthz` & `/readyz`, graceful `SIGINT`/`SIGTERM` shutdown, `--version` build info, and pluggable storage (`memory`, `sqlite`, `postgres`).

## Local Quickstart

```bash
make dev-secrets
cp config.example.yaml config.yaml
make run
```

In another terminal, test end-to-end with the built-in relying party (`goidc-rp`):

```bash
# Headless login + ID token signature/nonce/issuer/aud verification + /userinfo:
go run ./cmd/goidc-rp \
  -issuer http://localhost:8080 \
  -client-id orchestration \
  -client-secret dev-orchestration-secret \
  -redirect-uri http://localhost:8080/sso-callback \
  -scope "openid profile" \
  -username admin -password password

# Or interactive browser mode (prints an authorize URL and listens on redirect-uri):
go run ./cmd/goidc-rp -issuer http://localhost:8080 -client-id console -redirect-uri http://localhost:8087/
```

## Deploy goidc + Camunda 8 on Kubernetes

### Single-command cluster bring-up

Create a shared RSA signing key + client secrets, install `goidc`, and install Camunda 8 pointing at it:

```bash
ISSUER="https://goidc.example.com" \
OC_URL="https://camunda.example.com" \
sh -c '
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/goidc-key.pem &&
  kubectl create namespace camunda --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl -n camunda create secret generic goidc-signing-key --from-file=signing-key.pem=/tmp/goidc-key.pem --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl -n camunda create secret generic oidc-credentials \
    --from-literal=orchestration-client-secret=change-me-orchestration \
    --from-literal=connectors-client-secret=change-me-connectors \
    --dry-run=client -o yaml | kubectl apply -f - &&
  helm upgrade --install goidc ./deploy/helm/goidc -n camunda \
    --set signingKey.existingSecret=goidc-signing-key \
    --set ingress.enabled=true \
    --set ingress.host="${ISSUER#https://}" \
    --set config.issuer="${ISSUER}" \
    --set "config.clients[0].redirectUris[0]=${OC_URL}/sso-callback" &&
  helm repo add camunda https://helm.camunda.io && helm repo update &&
  helm upgrade --install camunda camunda/camunda-platform -n camunda -f camunda-values.yaml
'
```

> **Replicas & persistence**: `deploy/helm/goidc` defaults to `replicaCount: 1`. Running >1 replica with in-memory or SQLite storage will fail intermittently when an auth code issued by pod A is redeemed on pod B. Set `config.storage.driver: postgres` (with a shared `signingKey.existingSecret`) before scaling past 1 replica.

### Camunda Helm Values — Orchestration Cluster Only (8.8+, M4)

```yaml
global:
  security:
    authentication:
      method: oidc
  identity:
    auth:
      enabled: true
      type: "GENERIC"
      publicIssuerUrl:  https://goidc.example.com
      issuerBackendUrl: https://goidc.example.com
      authUrl:          https://goidc.example.com/authorize
      tokenUrl:         https://goidc.example.com/token
      jwksUrl:          https://goidc.example.com/.well-known/jwks.json
identityKeycloak: { enabled: false }
identity:         { enabled: false }
optimize:         { enabled: false }
webModeler:       { enabled: false }
console:          { enabled: false }
orchestration:
  enabled: true
  security:
    authentication:
      method: oidc
      oidc:
        clientId: orchestration
        audience: orchestration
        redirectUrl: https://camunda.example.com
        secret:
          existingSecret: oidc-credentials
          existingSecretKey: orchestration-client-secret
    authorizations: { enabled: true }
    initialization:
      defaultRoles:
        admin:
          users: ["admin"]
        connectors:
          clients: ["connectors"]
```

### Camunda Helm Values — Full Six-Client Stack (M7)

`deploy/helm/goidc/values.yaml` comes pre-configured with all six Camunda clients plus the M2M `connectors` client:

| Client | Type | Redirect URI | Audience |
|---|---|---|---|
| `identity` | confidential | `<IDENTITY_URL>/auth/login-callback` | `identity` |
| `orchestration` | confidential | `<OC_URL>/sso-callback` | `orchestration` |
| `optimize` | confidential | `<OPTIMIZE_URL>/api/authentication/callback` | `optimize` |
| `web-modeler-api` | confidential (`client_credentials`) | — | `web-modeler-public-api` (plus `orchestration`, `identity`, `console`) |
| `web-modeler` | **public** (PKCE required) | `<WEB_MODELER_URL>/login-callback` | `web-modeler-api` |
| `console` | **public** (PKCE required) | `<CONSOLE_URL>/` | `console` |

For Management Identity's first-run admin bootstrap, set `initialClaimName: camunda_admin` and `initialClaimValue: "true"` matching `users[].claims` in `values.yaml`. Note that Identity reads `initialClaimName`/`initialClaimValue` **only on first startup** and persists them in Postgres; changing them afterwards requires resetting Identity's database.

## Camunda Integration Findings & Caveats

- **Exact issuer match**: Spring Security compares the `iss` claim and discovery `issuer` byte-for-byte. No trailing slash, and `http` vs `https` must match everywhere.
- **No split-horizon DNS**: `publicIssuerUrl` and `issuerBackendUrl` must resolve under one identical URL from both the user's browser and cluster pods.
- **JWT access tokens with `aud`**: Camunda validates the **access token** against JWKS and rejects tokens missing the configured `aud` claim. Configure `audience` (and optional `audiences`) per client independently of `id`.
- **Client authentication**: Camunda uses `client_secret_basic` by default (`client_secret_post` and `none` for public clients are also supported).
- **Clock skew**: Keep cluster node clocks NTP-synced so short `exp`/`iat` checks don't fail.
- **Known limitation — Single Logout**: Camunda [does not support OIDC front-channel single logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html#ThirdPartyContent). Calling `/logout` clears the user's `goidc` session (and redirects to an exact-matched `postLogoutRedirectUris` entry), but logging out of one Camunda component will not log the user out of other Camunda components.

## Key Rotation & Multi-Tenancy

- **Key rotation**: Place the new RSA PEM at `signingKey` and list the previous PEM path(s) in `verificationKeys` (or concatenate multiple PEM blocks in `signingKey`, active signer first). `goidc` signs exclusively with the active key while serving and verifying all keys in `/.well-known/jwks.json` until old tokens expire.
- **Multi-tenancy mapping**: Add `tenantMappings` rules (`{claim, value, tenant}`) to map `groups`, `email`, `preferred_username`, or custom user `claims` into a `tenants` claim on access tokens, ID tokens, and `/userinfo`.

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | OIDC Discovery 1.0 metadata |
| `GET /.well-known/jwks.json` | Active + retiring public RSA keys (JWKS) |
| `GET/POST /authorize` | Authorization endpoint (PKCE `S256`) |
| `GET/POST /login` | HTML login form with bcrypt, IP rate limit & lockout |
| `GET/POST /logout` | RP-initiated logout (`end_session_endpoint`) |
| `POST /token` | `authorization_code`, `refresh_token`, `client_credentials` |
| `GET/POST /userinfo` | Scoped OIDC UserInfo endpoint |
| `POST /revoke` | Token revocation (RFC 7009) |
| `POST /introspect` | Token introspection (RFC 7662) |
| `GET /healthz`, `GET /readyz` | Liveness and readiness probes |
