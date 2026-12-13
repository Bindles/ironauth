# Security policy

## Supported versions

`v0.2.x` is the current line. Security fixes land on `main` and in a new patch
release.

## Report a vulnerability

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting:

<https://github.com/Bindles/ironauth/security/advisories/new>

Include the affected version or commit, the route or service method, the
preconditions, the steps to reproduce, and the impact you observed. If you
have a patch, include it in the advisory; do not open a pull request for an
unfixed vulnerability.

I will acknowledge the report as soon as I can, investigate it, and coordinate
a fix and a disclosure date with you. Please give me a reasonable window before
public disclosure.

## In scope

- The auth service and its state machines: registration, sign-in, reset,
  confirmation, unlock, magic links, remember-me, lockout and throttling.
- The `net/http` handler: routing, CSRF, cookies, JSON parsing, headers,
  session handling and the API token management routes.
- TOTP enrollment, the second-factor challenge, recovery codes, and the
  account email, password and Google-link changes.
- The Google authorization-code flow and account-linking rules.
- The in-memory store, the SMTP client and the queued mailer when used as
  shipped.

## Out of scope

- An application's own `Store` implementation, `Mailer`, session backend or
  reverse-proxy configuration.
- Account enumeration through an application's own pages, logs or mail
  provider.
- Denial of service from a deployment that ignores the documented request and
  throttling limits.
- Missing features that are listed as out of scope for this release in the
  [manual](README.md#scope-for-this-release).

## Security model

The [manual](README.md#security-model) describes the password hashing, session
rotation, token storage, CSRF rules, Google linking rules, TOTP rules, remember
cookies and headers. Read it before you deploy. The two settings most often wrong in production are:

- `BaseURL` must be the public `https://` origin.
- `SecureCookies` should be true, and the session store should have a positive
  max age.

The default `MemoryStore`, `MemoryMailer` and in-memory session store are for
tests and one-process prototypes. They are not durable.
