# Decisions

Architecture decisions for the shared auth surface. Each record is short on
purpose: it names the decision, the reason, and what would make the team revisit
it. "Accepted" means the current code and docs follow it.

## ADR-001: Passkeys and WebAuthn are out of scope for 1.x

- **Status:** Accepted
- **Date:** 2026-12-11
- **Applies to:** `iron-auth-core`, `iron::auth`, `iron-auth-axum` and the Go
  `github.com/Bindles/ironauth/auth` package.

### Context

Both ports support a second factor: TOTP with one-time recovery codes. Users
and application authors have asked for passkeys, and browsers now expose
WebAuthn on most platforms. "Devise-shaped" does not by itself require
WebAuthn, but a modern auth layer is expected to have an answer for it.

The question is not whether WebAuthn is good. It is whether this project can
ship it in 1.x without weakening the properties the current second factor
already has. It cannot yet.

### Decision

Passkeys and WebAuthn are **explicitly out of scope for 1.x**. This release
does not register credentials, store credential public keys, issue WebAuthn
challenges, or authenticate with an authenticator. There is no hidden or
experimental WebAuthn endpoint.

TOTP plus recovery codes remain the supported second factor. The existing TOTP
challenge applies after password, magic-link and Google sign-in; a remember
cookie never skips it. An email reset can change the password before a TOTP
challenge, but it does not create an authenticated session: when TOTP is on,
sign-in still requires the code. Recovery codes remain the supported path for
a lost authenticator.

### Threat model

| Concern | TOTP today | What WebAuthn would change |
|---|---|---|
| Phishing | A real-time relay can ask for a code and use it before it expires. | An origin-bound credential refuses a look-alike origin. This is the main security gain. |
| Credential theft at rest | The TOTP secret is in the user row; a database dump can generate codes. | The private key stays in the authenticator; the server stores only a public key. |
| Session theft | Unchanged: a stolen session cookie is still a session. | Unchanged. WebAuthn protects the sign-in ceremony, not the session. |
| Recovery | Recovery codes are one-use digests; losing them needs support. | Losing every device needs a recovery design, or the account is lost. A weak recovery path can undo the phishing resistance. |
| Device loss or sync | A new authenticator needs the TOTP secret again. | Platform sync can help, but recovery and multi-device enrollment become product decisions. |
| Origin and RP ID | None. | Requires HTTPS (or localhost), a stable RP ID, and careful handling of subdomains and origin changes. A wrong RP ID makes every credential unusable. |
| Attestation and policy | None. | Attestation formats, user verification, resident keys and enterprise policies add configuration and failure modes. |
| Replay | TOTP uses short time steps and a challenge attempt budget. | Challenges must be single-use, expiring and bound to the session and RP ID. A replay bug is a full bypass. |

The phishing gain is real, but it is not a drop-in addition. A partial
implementation would be worse than no implementation: users would believe the
account is phishing-resistant while the recovery path still accepts a password
and an email code.

### Why TOTP stays

- It is implemented, tested and available in both ports under the same rules.
- It has a recovery path that does not require an administrator or a second
  device.
- It works without JavaScript, a platform authenticator or a secure-context
  deployment.
- It keeps the two ports on one contract. Adding WebAuthn to only one runtime
  would break the parity promise.

TOTP is not phishing-resistant. The docs say so; this decision does not pretend
otherwise.

### Revisit triggers

Revisit this record when all of these are true, not before:

1. **Concrete demand:** at least two applications ask for passkeys with a
   deployment that can use them, not only a feature-list request.
2. **Owner:** a maintainer has shipped WebAuthn in production and can own the
   ceremonies, credential storage and browser interoperability.
3. **Recovery design:** there is a reviewed recovery path that does not let an
   email reset silently bypass the second factor, including a plan for lost
   devices and account lockout.
4. **Both ports:** the contract, schema and tests are designed for the Rust core
   and Go together. A one-port launch is not a parity release.
5. **Conformance:** shared vectors cover registration, authentication, replay,
   wrong RP ID, user-verification policy, credential deletion and recovery. A
   new case must fail both ports until it is fixed.
6. **Security review:** an independent review of the ceremony and recovery
   design has closed its findings.

Until then, this project says "no passkeys" plainly. A half-supported second
factor is a security claim the code cannot back.
