# Identity: OIDC, SAML login, SCIM provisioning

The Curlix Agent verifies caller identity in-process. OIDC/JWT guards
HTTP listener callers and approvers (see `docs/http-listener.md`).
SAML login and SCIM provisioning run on one optional listener
(`agent.auth`) for browser login and identity-provider user/group sync.

## Configuration

YAML, under `agent.auth`. Secrets are `{env:}`/`{file:}` references,
never inline; the SCIM token has no inline form at all. Certificates
are public PEM files.

```yaml
agent:
  auth:
    listen: 127.0.0.1:18090
    saml:
      entityId: https://app.example.com/saml        # SP entity ID / audience
      acsUrl: https://app.example.com/saml/acs      # assertion consumer URL
      idpEntityId: https://idp.example.com          # expected Issuer
      idpSsoUrl: https://idp.example.com/sso        # redirect-binding SSO
      idpCertFile: /etc/curlix/idp-signing.pem      # pinned IdP signing cert
      spCertFile: /etc/curlix/sp-signing.pem        # optional, in metadata
      groups: [admins]                              # any-of required groups
      groupAttribute: groups                        # assertion attribute name
    scim:
      token: {env: CURLIX_SCIM_TOKEN}               # or {file: /path}
```

The same shape can be supplied as JSON via `CURLIX_AGENT_AUTH`. The
value contains the SCIM token and is redacted in `config print`.
`allowInsecureHttp: true` permits `http://` URLs for local development
only. At least one of `saml` / `scim` must be configured; a SCIM token
under 16 characters refuses to start (fail closed).

## SAML login

| Endpoint | Behavior |
|---|---|
| `GET /saml/metadata` | SP metadata XML (`WantAssertionsSigned="true"`, POST ACS) for IdP import |
| `GET /saml/login` | Redirect to the IdP with a deflated AuthnRequest (`RelayState` passed through) |
| `POST /saml/acs` | Validates the signed `SAMLResponse`; returns `{subject, issuer, groups, expiresAt}` JSON |
| `GET /healthz` | Liveness |

Validation fails closed on every check:

- Exactly one assertion and exactly one enveloped XML signature over
  the assertion (or the response containing it), exclusive
  canonicalization, SHA-256/384/512 digest, RSA or ECDSA signature
  verified against the pinned IdP certificate. A `KeyInfo` certificate
  that differs from the pinned one is rejected. SHA-1, XPath
  transforms, unsigned responses, and DOCTYPE are rejected.
- Issuer equals `idpEntityId`; status is Success; `Destination` and
  subject-confirmation `Recipient` equal `acsUrl`; audience contains
  `entityId`; conditions and bearer confirmation are within their
  validity window (2-minute clock skew); assertion IDs are single-use
  (replay cache until expiry).
- `InResponseTo` is enforced when the ACS URL registered with the IdP
  carries `?requestId=<id>` from the login request.
- Group RBAC: the subject must be in one of `groups` (assertion
  `groupAttribute` values union SCIM-provisioned groups). Empty
  `groups` admits any verified subject.
- Only the NameID subject and group values are surfaced. Other
  assertion attributes (email, names) are never returned or logged.

## SCIM provisioning

Base path `/scim/v2`, `Authorization: Bearer <token>` on every call
(constant-time compare; missing/wrong token is `401`).

| Endpoint | Behavior |
|---|---|
| `POST /Users`, `GET /Users` | Create (409 on duplicate `userName`); list with `filter=userName eq "…"` (also `externalId`, `displayName`), `startIndex`/`count` |
| `GET/PUT/PATCH /Users/{id}` | Read, replace, PatchOp (`active`, `userName`, `externalId`, `displayName`; pathless object form supported) |
| `DELETE /Users/{id}` | Deactivates (record retained; login then fails closed) |
| `POST /Groups`, `GET /Groups` | Create (409 on duplicate `displayName`); list/filter as above |
| `GET/PUT/PATCH /Groups/{id}` | Members by user ID; PatchOp add/remove/replace `members`, `members[value eq "…"]` remove, rename |
| `DELETE /Groups/{id}` | Removes the group |
| `GET /ServiceProviderConfig` | Advertised capabilities (patch + filter) |

Unknown member user IDs are rejected (`400`) rather than silently
dropped. State is in-memory: after a restart the identity provider
re-syncs, which is the provisioning contract. A deactivated user is
denied SAML login even with a valid assertion; an active user's
provisioned group display names union with assertion groups for RBAC.

## Audit

One JSON record per decision on stdout (`component: curlix-identity`):
`kind` (`saml.login`, `scim.user.create`, `scim.user.update`,
`scim.user.deactivate`, `scim.group.create`, `scim.group.update`,
`scim.group.delete`), `subject_id` / `group_id` (opaque identity IDs
only), and `result`. Names, email addresses, tokens, and assertion
contents are never logged.

## Limits

- Signed AuthnRequests, encrypted assertions, single logout, and
  artifact binding are not implemented; assertions must be signed
  (response- or assertion-level) with the algorithms above.
- SCIM bulk, sorting, ETags, and password change are not supported
  (advertised as such in `ServiceProviderConfig`).
- Identity above covers HTTP-listener callers, approvers, SAML
  login, and SCIM provisioning. Native database sessions have no
  per-actor identity in the Agent today (see
  `docs/recording-and-grants.md` Limits), so OIDC/SAML subjects do
  not yet gate or attribute native database statements.

## Local proof harness

`bash e2e/proof/run.sh idp` proves OIDC verification, SAML login, and
SCIM provisioning against a local OIDC provider and SAML signer.
Fixture proof is not live vendor proof: no real identity provider is
contacted. Real-IdP steps are in `e2e/proof/README.md`.
