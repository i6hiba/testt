# Security Requirements Engineering (SRE) + STRIDE

## Scope
- Application: `index.php` (Device recognition service)
- Assets:
- `USER ID`, `DEVICE ID`
- Account identifiers (stored as HMAC)
- Session + CSRF token
- Security logs (`security.log`)

## SRE Plan
1. Identify security objectives
- Protect integrity of account-device binding
- Prevent web attacks (XSS, CSRF, brute force, tampering)
- Keep sensitive identifiers non-plaintext in storage

2. Define security requirements
- R1: Escape all dynamic HTML output
- R2: Enforce CSRF token on every POST action
- R3: Validate and sanitize all untrusted input
- R4: Add rate limiting for abuse resistance
- R5: Log suspicious/security-relevant events
- R6: Secure session handling and session rotation on auth events
- R7: Authentication + authorization for admin-only functions
- R8: Use password hashing for admin credential verification
- R9: Use security headers (CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy)
- R10: Protect persistent account key (HMAC)

3. Verification checklist
- `php -l index.php` passes
- Manual checks:
- CSRF missing/invalid returns error + log
- More than 5 POSTs/min per IP blocked
- Suspicious events appear in `security.log`
- Admin panel hidden unless authenticated

## STRIDE Threat Model
### S - Spoofing
- Threat: forged account/device signals
- Mitigations:
- Validate `signals` against `HTTP_USER_AGENT`
- Immutable device ownership mapping
- Admin authentication via `password_verify`

### T - Tampering
- Threat: modify POST payloads / rebind device
- Mitigations:
- Server-side input validation
- CSRF protection
- Cross-account device-link prevention + logging

### R - Repudiation
- Threat: attacker denies actions
- Mitigations:
- Structured JSON security logging with UTC timestamps and IP

### I - Information Disclosure
- Threat: leaking account identifiers
- Mitigations:
- Store account key as HMAC hash (not plaintext)
- Escape output with `htmlspecialchars`

### D - Denial of Service
- Threat: repeated abuse attempts
- Mitigations:
- Rate limiting (5 attempts/minute/IP)

### E - Elevation of Privilege
- Threat: unauthorized access to security logs/admin actions
- Mitigations:
- Admin session flag + login/logout flow
- Session ID rotation after login/logout

## SQL Injection note
- Current implementation uses JSON files (no SQL engine), so SQL injection surface is not active.
- Defensive control is still applied through strict input validation.
- If migrated to DB later, enforce prepared statements (PDO) only.

## Operational notes
- Set environment variable `DEVICE_ACCOUNT_HMAC_SECRET` (>=32 chars)
- Set environment variable `DEVICE_ADMIN_PASSWORD_HASH` as output of `password_hash()`
