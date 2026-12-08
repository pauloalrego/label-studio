# OIDC test stack (Label Studio + Authentik, all in Docker)

From the repository root:

    docker compose -f docker-compose.yml -f deploy/oidc-test/docker-compose.yml up -d --build

- Label Studio: http://localhost:8080 (login page shows only the SSO button)
- Authentik: http://authentik.localhost:9000 (admin: `akadmin` / `admin-test-only`)
- Test users (Authentik): `alice` / `alice-test-only` (in group `label-studio`, allowed),
  `bob` / `bob-test-only` (not in the group, refused with a 403 page).

`authentik.localhost` resolves to 127.0.0.1 in browsers; inside Docker it is a network alias of the
Authentik server, so the issuer is identical for the browser and for Label Studio.

Stop: `docker compose -f docker-compose.yml -f deploy/oidc-test/docker-compose.yml down` (add `-v` to
also drop the Authentik database; Label Studio data lives in `./mydata` and `./postgres-data`).

All secrets here are dummy test values. Do not reuse them.
