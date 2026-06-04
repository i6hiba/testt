# Device Recognition Guide

## Purpose

The application uses device recognition to make sure one employee email is linked to one trusted device only. After linking, that trusted device can access the attendance page without entering the email again.

## What The System Does Not Collect

The application does not collect hardware-level identifiers such as:

- MAC address
- IMEI
- hardware serial number

Web browsers do not expose those values to normal web applications, and the current system intentionally stays within privacy-safe browser signals.

## Signals Used

The browser sends these signals to the server:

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
- installation ID

The installation ID is generated in the browser and saved in `localStorage` under `employee_device_installation_id`.

## Server-Side IDs

The server creates:

- `USER ID`: starts with `usr_`
- `DEVICE ID`: starts with `dev_`

The browser does not choose these IDs.

## Matching Rules

The system builds three important locks:

- `device_owner_by_signature`: strict device signature ownership.
- `device_owner_by_fingerprint`: broader device fingerprint ownership.
- `device_owner_by_installation`: browser installation ownership.

These maps help enforce:

- One device cannot be linked to multiple employee emails.
- One employee email cannot be linked to multiple devices.
- A known trusted device can be recognized again.

## Trusted Device Cookie

After successful linking, the server creates a trusted token and stores it in an HTTP-only cookie named `trusted_device_token`.

On later visits:

1. The server reads the cookie.
2. The token is checked against `.device_recognition_store.json`.
3. The stored user and device are loaded.
4. If the device is still valid, the attendance page opens automatically.

If the token is missing, invalid, or no longer matches the stored device, the user must re-link using the original email.

## Signal Drift

Small changes can happen over time, such as browser updates or operating system updates. The system compares current signals with stored signals. If a known device changes more than expected, access is rejected and the event is logged.

## Privacy Notes

- Email is stored as an HMAC hash, not as plaintext.
- IP address is used for security and approximate display.
- The UI displays approximate IP patterns instead of treating IP as a permanent identity.
- Device recognition is practical, not perfect, because browsers intentionally limit hardware access.

## Practical Limitations

A web application cannot guarantee perfect physical device identity. Browser storage can be cleared, browsers can change, and some signals can vary. This project improves attendance integrity by combining server-side IDs, browser installation ID, signatures, fingerprints, cookies, and security logging.
