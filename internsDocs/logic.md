# Logic

## Overview

The application is a single PHP page that handles device linking, trusted device recognition, and daily attendance. It uses JSON files as local storage instead of a database.

## Device Linking Logic

When the user submits an email for the first time, the browser sends device signals to the server. These signals include browser, operating system, device type, screen size, timezone, language, platform, hardware concurrency, touch points, pixel ratio, and a browser installation ID stored in `localStorage`.

The server builds:

- A device signature for strict device recognition.
- A device fingerprint for broader device matching.
- An installation ID lock from the browser's local storage value.

The system then checks whether:

- The same device is already linked to another email.
- The same email is already linked to another device.
- The current device matches an existing trusted device.

If the checks pass, the system creates or updates the user record and stores the linked device.

## Trusted Device Logic

After a device is linked, the application creates a trusted token and stores it in an HTTP-only cookie. On future visits, the application uses the token to find the linked email, user ID, and device ID.

If the token and device still match the stored data, the attendance page opens automatically. If the token is invalid or the device no longer matches, trusted access is revoked and the user must re-link using the original email.

## Attendance Logic

Attendance records are stored by UTC date. A trusted device can:

- Record one check-in per day.
- Record one check-out per day.
- Record check-out only after check-in.

Each attendance record includes:

- UTC date.
- Check-in timestamp.
- Check-out timestamp.
- Hashed email.
- User ID.
- Device ID.
- IP information.

## Security Logic

The application uses a CSRF token for form submissions and security headers for safer browser behavior. Suspicious events are written to `security.log`, including invalid CSRF tokens, trusted device mismatch, cross-account device linking attempts, and attempts to use an email on a second device.

Emails are not stored directly. They are normalized and stored as HMAC hashes.
