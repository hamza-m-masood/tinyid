<p align="center">
  <img src="assets/tinyid.png" alt="tinyid mascot" width="180" />
</p>

<h1 align="center">tinyid</h1>

<p align="center">
  A lightweight, single-binary, generic OpenID Connect (OIDC) Identity Provider written in Go with minimal dependencies. Works with any standard OIDC relying party, SPA, M2M API client, or Spring Security / Camunda 8 cluster.
</p>

## Features

- **Discovery & JWKS**: `/.well-known/openid-configuration`, `/.well-known/jwks.json` with deterministic RFC 7638 SHA-256 `kid`s and RS256 signing.
- **Grants**:
  - `authorization_code` with PKCE (`S256`), single-use short-lived codes, confidential (`client_secret_basic`, `client_secret_post`) and public (`none`, mandatory PKCE) clients.
  - `refresh_token` (`offline_access`) with rotation, scope narrowing, and whole-family replay revocation (RFC 6749 §10.4).
  - `client_credentials` M2M tokens (no user `sub`, carries `client_id` and configured/requested `aud`).
- **JWT Access Tokens (RFC 9068)**: signed RS256 JWTs with independent per-client `audience` / `audiences`, `preferred_username`, `email`, `groups`, arbitrary custom `claims`, and `tenantMappings`.
- **Session & Token Lifecycle**: `/login` (constant-time bcrypt, per-IP rate limiting & per-username lockout), `/logout` (OIDC RP-Initiated Logout 1.0), `/userinfo`, `/revoke` (RFC 7009), `/introspect` (RFC 7662).
- **Operations**: CORS on browser-callable endpoints, structured JSON request & audit logs, key rotation (`verificationKeys` or multi-PEM Secret), `/healthz` & `/readyz`, graceful `SIGINT`/`SIGTERM` shutdown, `--version` build info, and pluggable storage (`memory`, `sqlite`, `postgres`).

## Local Quickstart

```bash
make dev-secrets
cp config.example.yaml config.yaml
make run
```

In another terminal, test end-to-end with the built-in relying party (`tinyid-rp`):

```bash
# Headless login + ID token signature/nonce/issuer/aud verification + /userinfo:
go run ./cmd/tinyid-rp \
  -issuer http://localhost:8080 \
  -client-id web-app \
  -client-secret dev-client-secret \
  -redirect-uri http://localhost:9090/callback \
  -scope "openid profile" \
  -username admin -password password

# Or interactive browser mode (prints an authorize URL and listens on redirect-uri):
go run ./cmd/tinyid-rp -issuer http://localhost:8080 -client-id spa-app -redirect-uri http://localhost:8087/
```

## Deploying on Kubernetes (Helm)

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/tinyid-key.pem
kubectl create secret generic tinyid-signing-key --from-file=signing-key.pem=/tmp/tinyid-key.pem
helm upgrade --install tinyid ./deploy/helm/tinyid \
  --set signingKey.existingSecret=tinyid-signing-key \
  --set ingress.enabled=true \
  --set ingress.host=tinyid.example.com \
  --set config.issuer=https://tinyid.example.com
```

> **Replicas & persistence**: `deploy/helm/tinyid` defaults to `replicaCount: 1`. Running >1 replica with in-memory or SQLite storage will fail intermittently when an auth code issued by pod A is redeemed on pod B. Set `config.storage.driver: postgres` (with a shared `signingKey.existingSecret`) before scaling past 1 replica.

## Key Rotation & Multi-Tenancy

- **Key rotation**: Place the new RSA PEM at `signingKey` and list the previous PEM path(s) in `verificationKeys` (or concatenate multiple PEM blocks in `signingKey`, active signer first). `tinyid` signs exclusively with the active key while serving and verifying all keys in `/.well-known/jwks.json` until old tokens expire.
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

---

## Example Integration: Camunda 8

`tinyid` is completely generic, and includes an optional Helm values overlay (`deploy/helm/tinyid/values-camunda.yaml`) for running against Camunda 8 clusters.

### Single-command cluster bring-up

```bash
ISSUER="https://tinyid.example.com" \
OC_URL="https://camunda.example.com" \
sh -c '
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/tinyid-key.pem &&
  kubectl create namespace camunda --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl -n camunda create secret generic tinyid-signing-key --from-file=signing-key.pem=/tmp/tinyid-key.pem --dry-run=client -o yaml | kubectl apply -f - &&
  kubectl -n camunda create secret generic oidc-credentials \
    --from-literal=orchestration-client-secret=change-me-orchestration \
    --from-literal=connectors-client-secret=change-me-connectors \
    --dry-run=client -o yaml | kubectl apply -f - &&
  helm upgrade --install tinyid ./deploy/helm/tinyid -n camunda \
    -f ./deploy/helm/tinyid/values-camunda.yaml \
    --set signingKey.existingSecret=tinyid-signing-key \
    --set ingress.enabled=true \
    --set ingress.host="${ISSUER#https://}" \
    --set config.issuer="${ISSUER}" \
    --set "config.clients[0].redirectUris[0]=${OC_URL}/sso-callback" &&
  helm repo add camunda https://helm.camunda.io && helm repo update &&
  helm upgrade --install camunda camunda/camunda-platform -n camunda -f camunda-values.yaml
'
```

### Camunda Helm Values (Orchestration Cluster 8.8+)

```yaml
global:
  security:
    authentication:
      method: oidc
  identity:
    auth:
      enabled: true
      type: "GENERIC"
      publicIssuerUrl:  https://tinyid.example.com
      issuerBackendUrl: https://tinyid.example.com
      authUrl:          https://tinyid.example.com/authorize
      tokenUrl:         https://tinyid.example.com/token
      jwksUrl:          https://tinyid.example.com/.well-known/jwks.json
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

### Full Six-Client Camunda Stack (`values-camunda.yaml`)

| Client | Type | Redirect URI | Audience |
|---|---|---|---|
| `identity` | confidential | `<IDENTITY_URL>/auth/login-callback` | `identity` |
| `orchestration` | confidential | `<OC_URL>/sso-callback` | `orchestration` |
| `optimize` | confidential | `<OPTIMIZE_URL>/api/authentication/callback` | `optimize` |
| `web-modeler-api` | confidential (`client_credentials`) | — | `web-modeler-public-api` (+ `orchestration`, `identity`, `console`) |
| `web-modeler` | **public** (PKCE required) | `<WEB_MODELER_URL>/login-callback` | `web-modeler-api` |
| `console` | **public** (PKCE required) | `<CONSOLE_URL>/` | `console` |

For Management Identity's first-run admin bootstrap, configure `initialClaimName: camunda_admin` and `initialClaimValue: "true"` matching `users[].claims` in `values-camunda.yaml` (read only on first startup and persisted in Identity's Postgres).

### Notes & Known Limitations

- **Exact issuer match & no split-horizon DNS**: `publicIssuerUrl` and `issuerBackendUrl` must resolve under one identical canonical URL (no trailing slash, matching scheme) from both browser and cluster pods.
- **JWT access token `aud`**: Resource servers validate the **access token** against JWKS and require a matching `aud` claim; configure `audience` (and optional `audiences`) per client independently of `id`.
- **Single logout**: Camunda [does not support OIDC front-channel single logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html#ThirdPartyContent). `/logout` clears the `tinyid` session, but logging out of one Camunda component will not log the user out of the others.
