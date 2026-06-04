# Code Explanation

This document explains the current `Device-Locked Attendance` implementation in `index.php`.

## Overview

The application links one employee email to one trusted device. After the first successful link, the same device can open the daily attendance page directly and record check-in and check-out.

The project uses local JSON files for persistence:

- `.device_recognition_store.json`: users, linked devices, ownership maps, and trusted tokens.
- `.attendance_store.json`: daily attendance records.
- `security.log`: security-relevant events.

## Main Flow

1. A new employee opens the page.
2. The employee enters an email.
3. JavaScript collects browser/device signals and sends them with the form.
4. PHP validates the email, CSRF token, and device signals.
5. The system checks whether the email or device is already linked.
6. If allowed, it creates a user ID, device ID, and trusted-device cookie.
7. On later visits, the trusted cookie and stored device data open the attendance page automatically.
8. The employee can record one check-in and one check-out per UTC day.

## Important Functions

- `getClientIp()`: Reads the client IP from server variables.
- `normalizeEmail()`: Trims and lowercases the employee email.
- `loadJsonFile()` / `saveJsonFile()`: Read and write JSON data with file locking.
- `loadDeviceStore()` / `saveDeviceStore()`: Manage device-recognition storage.
- `loadAttendanceStore()` / `saveAttendanceStore()`: Manage attendance storage.
- `logSecurityEvent()`: Writes suspicious events to `security.log`.
- `hashEmail()`: Stores email as an HMAC hash instead of plaintext.
- `createUniqueId()`: Generates `usr_...` and `dev_...` IDs.
- `parseSignals()`: Parses browser-submitted device signals.
- `validateSignalsAgainstUserAgent()`: Checks that submitted browser and OS signals match the request user agent.
- `buildDeviceSignature()`: Creates a strict signature for device matching.
- `buildDeviceFingerprint()`: Creates a broader fingerprint for cross-account device checks.
- `buildDeviceLabel()`: Creates a readable label such as browser + operating system.
- `scoreSignals()`: Compares current signals with stored signals.
- `issueTrustedAccess()`: Creates a trusted token cookie and server-side token record.
- `resolveTrustedAuthFromCookie()`: Resolves trusted device access from the cookie.
- `markCheckIn()` / `markCheckOut()`: Write daily attendance records.

## Data Storage

### Device Store

`.device_recognition_store.json` contains:

```json
{
  "users": {},
  "device_owner_by_signature": {},
  "device_owner_by_fingerprint": {},
  "device_owner_by_installation": {},
  "trusted_tokens": {}
}
```

Each user stores:

- `user_id`
- linked `devices`
- `devices_by_signature`
- `registered_at`

Each device stores:

- `device_id`
- `signature`
- `fingerprint`
- `installation_id`
- readable `label`
- collected `signals`
- `first_seen`
- `last_seen`
- `last_ip`

### Attendance Store

`.attendance_store.json` contains records like:

```json
{
  "records": [
    {
      "date_utc": "2026-04-30",
      "check_in_utc": "2026-04-30T11:22:34+00:00",
      "check_out_utc": "2026-04-30T11:22:37+00:00",
      "email_hash": "hash",
      "user_id": "usr_example",
      "device_id": "dev_example",
      "ip": "::1",
      "last_ip": "::1"
    }
  ]
}
```

## Client-Side Signals

The page collects:

- browser
- operating system
- device type
- screen size
- timezone
- language
- platform
- device pixel ratio
- hardware concurrency
- max touch points
- installation ID stored in `localStorage`

The installation ID helps lock the browser installation to the original employee email.

## Attendance Rules

- Check-in can be recorded once per UTC day.
- Check-out can be recorded once per UTC day.
- Check-out is only allowed after check-in.
- Attendance actions require a trusted session or valid trusted-device cookie.

## Security Controls

- CSRF token validation on POST requests.
- HTML output escaping with `htmlspecialchars`.
- Email format and length validation.
- Device signal validation against the request user agent.
- Email stored as HMAC hash, not plaintext.
- HTTP-only trusted-device cookie.
- Security headers: CSP, X-Frame-Options, and X-Content-Type-Options.
- Security logging for suspicious attempts.
