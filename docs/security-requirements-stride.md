# Security Requirements Engineering (SRE) + STRIDE

## Scope

Application: `index.php` (`Device-Locked Attendance`)

Main assets:

- Employee email hash
- `USER ID`
- `DEVICE ID`
- Trusted-device token
- CSRF token
- Attendance records
- Device-recognition store
- Security log

## Security Objectives

- Protect the integrity of the email-to-device binding.
- Prevent one device from being reused with multiple emails.
- Prevent one email from being reused on multiple devices.
- Prevent unauthorized attendance actions.
- Avoid storing employee email in plaintext.
- Log suspicious actions for review.

## Current Security Requirements

- R1: Escape dynamic HTML output.
- R2: Validate CSRF token on every POST request.
- R3: Validate and normalize email input.
- R4: Validate browser-submitted device signals.
- R5: Compare device signals against the request user agent.
- R6: Store employee email as HMAC hash.
- R7: Use HTTP-only trusted-device cookie.
- R8: Prevent cross-account device linking.
- R9: Prevent second-device linking for an existing email.
- R10: Log suspicious events in `security.log`.
- R11: Use browser security headers.
- R12: Use file locking when writing JSON storage.

## STRIDE Threat Model

### S - Spoofing

Threat: An attacker tries to pretend to be a trusted device.

Mitigations:

- Trusted-device token is checked server-side.
- Device signature must match stored data.
- Browser and OS signals are validated against the request user agent.
- Invalid trusted-device attempts are logged.

### T - Tampering

Threat: An attacker modifies POST data to bind a different email or device.

Mitigations:

- Server-side email validation.
- Server-side signal parsing and validation.
- CSRF protection.
- Cross-account device ownership checks.
- File writes use locking.

### R - Repudiation

Threat: A user denies suspicious linking or attendance actions.

Mitigations:

- Security events are written to `security.log`.
- Attendance records include UTC timestamps, user ID, device ID, and IP.

### I - Information Disclosure

Threat: Sensitive employee identity data is exposed.

Mitigations:

- Email is stored as HMAC hash.
- Dynamic output is escaped.
- The app does not collect hardware serials, IMEI, or MAC address.

### D - Denial of Service

Threat: Repeated requests or repeated linking attempts overload or pollute storage.

Current mitigations:

- Input validation rejects invalid data.
- JSON writes use file locking to reduce corruption risk.
- Suspicious attempts are logged.

Recommended enhancement:

- Add rate limiting per IP or per email hash.

### E - Elevation of Privilege

Threat: An untrusted device gains attendance access.

Mitigations:

- Attendance actions require a trusted session or trusted-device cookie.
- Existing email cannot be linked to a new device.
- Existing device cannot be linked to a new email.
- Trusted access is revoked when token or signature validation fails.

## Verification Checklist

- `php -l index.php` passes.
- New email can link to a new device.
- Same trusted device opens attendance page automatically.
- Same device with a different email is rejected.
- Same email from a different device is rejected.
- Check-in works once per UTC day.
- Check-out works only after check-in.
- Duplicate check-out is blocked.
- Suspicious events appear in `security.log`.

## Production Recommendations

- Move JSON storage to MySQL or PostgreSQL.
- Set a strong `DEVICE_ACCOUNT_HMAC_SECRET` environment variable.
- Add rate limiting.
- Add an admin review/revoke page for trusted devices.
- Add a retention policy for logs and attendance records.
- Serve only over HTTPS in production.
