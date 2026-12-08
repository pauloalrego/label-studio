# OIDC login (`oidc_login`)

Single sign-on for Label Studio through any OpenID Connect provider (Authentik, Keycloak, ...). The flow is
authorization code with PKCE (S256). There is no provider-specific code: everything comes from standard discovery
and standard claims.

The feature is **off** unless `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` are all set. With it off,
Label Studio behaves exactly as before. Setting only one or two of them is an error: Label Studio refuses to start
(`ImproperlyConfigured`, naming the missing variables but never the values) instead of silently leaving password
login open.

Routes:

| Route | Name | Purpose |
|-------|------|---------|
| `/auth/oidc/` | `oidc-start` | Redirects to the provider |
| `/auth/oidc/callback/` | `oidc-callback` | Redirect URI registered at the provider |
| `/user/login/legacy/` | `user-login-legacy` | Emergency password login for superusers (needs `OIDC_LEGACY_LOGIN`) |

## Configuration

| Variable | Default | Meaning |
|----------|---------|---------|
| `OIDC_ISSUER` | (unset) | Issuer URL; `/.well-known/openid-configuration` is appended for discovery. Required |
| `OIDC_CLIENT_ID` | (unset) | Client id. Required |
| `OIDC_CLIENT_SECRET` | (unset) | Client secret. Required |
| `OIDC_PROVIDER_ID` | `oidc` | Key under which identities are stored (`provider_id` + `sub`). Do not change it after users have signed in |
| `OIDC_PROVIDER_NAME` | `SSO` | Name shown on the login button and the error page |
| `OIDC_SCOPES` | `openid profile email` | Scopes requested. Add the scope that carries your groups claim if the provider needs one |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim that lists the user's groups |
| `OIDC_REQUIRED_GROUP` | (unset) | Group a user must belong to. Unset (or a value that is empty once trimmed and stripped of a leading `/`) means no group check and a warning at startup |
| `OIDC_PASSWORD_URL` | (unset) | Defined but **unused**: Label Studio's account page has no password-change UI, so no link is rendered |
| `OIDC_ASSUME_EMAIL_VERIFIED` | `false` | Treat every email as verified when the provider sends no `email_verified` claim. Safe only if users cannot change their own email at the provider (see "Email verification and account takeover") |
| `OIDC_LEGACY_LOGIN` | `false` | Enables the emergency superuser password login (see below) |

### Claims must be in the ID token

Label Studio reads claims from the validated **ID token only**; it does not call the userinfo endpoint. `email`,
`email_verified`, the groups claim and `auth_time` must therefore be included in the ID token itself, not only on
the userinfo endpoint (Authentik: enable including claims in the ID token on the provider; Keycloak: turn on
"Add to ID token" on each mapper). When they are missing, sign-in is refused with the `not_in_group` or
`missing_email` page, an existing account is not linked (`unverified_email`), and step-up never succeeds
(no `auth_time`).

### Email verification and account takeover

An unknown `sub` whose verified email matches an existing local user is linked to that user. Turn on
`OIDC_ASSUME_EMAIL_VERIFIED=true` only when users **cannot change their own email at the provider** (in Authentik,
turn self-service email change off in the user settings flow). If they can, a provider user can set a colleague's
email on their own account, sign in, and be linked to the colleague's not yet linked local account, taking it over
with all its projects. The same holds for a provider that reports `email_verified: true` for addresses it never
checked.

The redirect URI is `<HOST>/auth/oidc/callback/`, where `<HOST>` is Label Studio's `HOST` setting
(`settings.HOSTNAME`) when set, otherwise the URL of the incoming request.

## Behavior

Who gets in:

- The identity key is the `sub` claim under `OIDC_PROVIDER_ID`, never the email. An existing link always wins:
  no email check and no email sync happen on later logins.
- The group check (`OIDC_REQUIRED_GROUP` against `OIDC_GROUPS_CLAIM`) runs on **every** login, including for
  already linked users. Matching is exact (never substring); a leading `/` is ignored on both sides, so Keycloak's
  `/team` and `team` both match `team`. The claim may be a string or a list.
- Unknown `sub` and an email nobody has: a user is created with an unusable password and attached to an
  organization through `assign_organization` (the existing first organization, or a new "Label Studio" one).
- Unknown `sub` and an email that matches an existing local user (case-insensitive): the user is linked, keeping
  their projects, but only if the provider reports the email as verified (`email_verified` true, or
  `OIDC_ASSUME_EMAIL_VERIFIED=true`).

What is refused (403 page, nothing is written):

- Not in the required group; no `sub`; no email; unverified email for an existing account; a profile value the
  database cannot store (for example an over-long email).
- An existing **superuser or staff** account with that email is never linked automatically (see `oidc_link_user`).
- An inactive account; an account already linked to another subject under the same provider; two local accounts
  whose emails differ only by case; a new user that could not be given an organization.
- Provider or protocol errors (bad state, failed token exchange, invalid ID token signature, unreachable provider).

While OIDC is on:

- `POST /user/login/` and `/user/signup/` are refused (403). The login page shows the SSO button.
- Password authentication is refused for everyone, including `/admin/login/` and `/api-auth/login/`, except for
  superusers when `OIDC_LEGACY_LOGIN` is on (`PasswordGuardBackend`; every identifier passed to `authenticate()`
  must name only superusers).
- Sessions and API tokens are **not** deprovisioned: removing a user from the group or disabling them at the
  provider does not end an open Label Studio session or invalidate their API tokens. The group check applies at
  the next login. Disable or delete the local user (or revoke tokens) to cut access immediately.
- Logout ends only the Label Studio session, not the provider session (no RP-initiated logout).

### Emergency login and its exposure

**In short: restrict `/user/login/legacy/`, `/admin/login/` and `/api-auth/login/` at the reverse proxy.**

`/user/login/legacy/` accepts email and password, works **only for superusers**, and returns 404 unless
`OIDC_LEGACY_LOGIN=true`. It enforces CSRF, re-checks that the authenticated account is a superuser (even with a
custom `USER_AUTH` or login form), and logs each use as a warning. A superuser without any organization is signed
in without an active organization (to reach `/admin/` and repair the instance).

Be aware that, while `OIDC_LEGACY_LOGIN` is on, `/admin/login/` and `/api-auth/login/` also accept a superuser
password (the guard backend lets superuser passwords through everywhere, not only on this route). If Label Studio is
reachable from the internet, restrict all three paths at the reverse proxy (for example by IP).

Also, the superuser-only password endpoints have a timing difference that can reveal which emails belong to
superuser accounts while legacy login is on. Another reason to restrict them and to leave `OIDC_LEGACY_LOGIN` off
when you do not need it. With it off, superusers can only sign in through OIDC (a startup warning says so).

### Linking superusers: `oidc_link_user`

```
python label_studio/manage.py oidc_link_user <email> <sub> [--provider-id ID]
```

Links an existing user (email matched case-insensitively) to an OIDC `sub`. Use it for superuser and staff accounts.
It refuses when no or several users match, when the `sub` is already linked, or when the user already has an
identity for that provider. `--provider-id` defaults to `OIDC_PROVIDER_ID`. Find the `sub` in the provider's user
record or, more reliably, from an ID token issued for that user. Authentik: copy the `sub` claim from an ID token
issued for that user (for example by decoding the ID token of a test login): Authentik's subject mode is
configurable (hashed user id, username, email, UUID, ...), so it is not necessarily the user's UID. Keycloak: the
user id.

### Step-up (sensitive actions)

Some actions, such as creating an API token, need a recent proof of identity (see `users/step_up.py`). OIDC users
are asked to sign in again at the provider instead of confirming a password:

- While OIDC is on, `STEP_UP_METHOD` is `oidc_login.step_up.step_up_method`: every non-superuser with an identity
  under the current `OIDC_PROVIDER_ID` gets the `reauthenticate` method, **even if** the account still has a usable
  local password (accounts linked by email keep their old password). Confirming that password at
  `POST /api/current-user/step-up` is refused. Superusers and unlinked users keep the default behavior (password
  if they have one), because superusers may still use the emergency password route.

- A plain OIDC sign-in does **not** count as step-up, because the provider may have reused its own session.
- `/user/reauthenticate/` ends the Label Studio session and restarts login with `reauth=1`, which sends
  `prompt=login&max_age=0` to the provider. The sign-in counts as step-up only if the validated ID token carries an
  integer `auth_time` that is not earlier than the moment the reauthentication started (60 s clock skew allowed).
- So the provider **must emit `auth_time`** in the ID token. If it does not, sensitive actions stay blocked for
  OIDC users (fail closed).

## Provider setup

Redirect URI everywhere: `<HOST>/auth/oidc/callback/`.

### Authentik

1. Create an **OAuth2/OpenID Provider**: client type Confidential, redirect URI as above, signing key set. Note the
   client id and secret.
2. Create an **Application** bound to that provider and note its slug.
3. Restrict access with a group policy: bind the group (for example `label-studio`) to the application, so only its
   members can authorize.
4. Add a scope mapping that emits the groups, for example a property mapping with scope `groups` returning
   `{"groups": [g.name for g in request.user.ak_groups.all()]}`, and select it in the provider's scopes. Add
   `groups` to `OIDC_SCOPES` if your mapping uses that scope name.
5. Make sure `email_verified` is emitted (a mapping that returns `{"email_verified": True}` for verified emails), or
   set `OIDC_ASSUME_EMAIL_VERIFIED=true` only after turning off self-service email change for users (see "Email
   verification and account takeover").
6. Turn on including claims in the ID token on the provider, so `email`, `email_verified`, `groups` and `auth_time`
   are in the ID token (see "Claims must be in the ID token"). Authentik includes `auth_time`; confirm it (needed for
   step-up).
7. Discovery issuer: `OIDC_ISSUER=https://<host>/application/o/<slug>/`

```
OIDC_ISSUER=https://auth.example.com/application/o/label-studio/
OIDC_CLIENT_ID=...
OIDC_CLIENT_SECRET=...
OIDC_SCOPES="openid profile email groups"
OIDC_REQUIRED_GROUP=label-studio
```

### Keycloak

1. In your realm, create a **Client**: OpenID Connect, client authentication on (confidential), standard flow on,
   valid redirect URI as above.
2. Add a **Group Membership** mapper (client scope or dedicated scope) with token claim name `groups` and
   "Add to ID token" on. Check "Add to ID token" on the email and email-verified mappers too. Turn off "Full group
   path" if you prefer plain names; with it on, values look like `/team`, which also matches
   `OIDC_REQUIRED_GROUP=team` because the leading `/` is ignored.
3. Keycloak sends `email_verified` and `auth_time` by default for the standard scopes; confirm `auth_time` is in
   the ID token (needed for step-up).
4. Discovery issuer: `OIDC_ISSUER=https://<host>/realms/<realm>`

```
OIDC_ISSUER=https://sso.example.com/realms/main
OIDC_CLIENT_ID=label-studio
OIDC_CLIENT_SECRET=...
OIDC_REQUIRED_GROUP=label-studio
```

Provider-side claims behavior in the lists above (Authentik mapping expression, `auth_time` defaults) is written from
the providers' documented behavior and was **not verified** against a live instance from this repository.

## Future multi-organization work

`assign_organization` in `oidc_login/organizations.py` is the single place where the OIDC flow decides which
organization a newly created user joins. Swap that function (personal organizations, invitations, ...) without
touching the routes or the resolver.

## Manual verification checklist

Run against a real Authentik, then repeat the member/non-member checks against Keycloak, with the env vars set and
`OIDC_REQUIRED_GROUP` set:

- [ ] A member signs in and lands on the projects page.
- [ ] A non-member sees the 403 page.
- [ ] `POST /user/login/` is refused.
- [ ] `/user/signup/` is refused.
- [ ] `/admin/login/` refuses a staff user's password.
- [ ] `/user/login/legacy/` (with `OIDC_LEGACY_LOGIN=true`) works for a superuser and is refused for a normal user.
- [ ] An existing local user with the same verified email keeps their projects after the first OIDC login.
- [ ] An existing superuser is refused auto-link until `manage.py oidc_link_user <email> <sub>` is run.
- [ ] A step-up protected action (for example creating an API token) asks the SSO user to re-authenticate and
      succeeds after `/user/reauthenticate/`.
- [ ] An email-linked user who still has a local password is asked to re-authenticate (not to confirm the password).
- [ ] Setting only `OIDC_ISSUER` makes Label Studio refuse to start.
- [ ] Member and non-member behave the same against Keycloak.
