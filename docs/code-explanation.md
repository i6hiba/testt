# Code Explanation

This document explains the structure and functionality of the device recognition system implemented in `index.php`.

## Overview

The system provides secure device recognition for web applications, assigning unique USER IDs and DEVICE IDs based on email and device signatures. It ensures that each email has exactly one USER ID, and each device (identified by its signature) has exactly one DEVICE ID. IDs are persistent and do not change unless manually regenerated. Email validation and input sanitization are enforced.

## Key Features

- **Unique IDs**: USER ID is unique per email, DEVICE ID is unique per device signature across all accounts.
- **Immutability**: IDs cannot be changed except through manual regeneration.
- **One Email, One USER ID**: Each email address maps to exactly one USER ID.
- **One Device, One DEVICE ID**: Each device signature maps to exactly one DEVICE ID, regardless of email.
- **Email Validation**: Email must be valid if provided.
- **Input Validation**: All inputs are sanitized and validated for length and format.
- **Privacy-Safe**: No hardware identifiers collected; uses software signals only.

## File Structure

- `index.php`: Main application file containing PHP logic, HTML, CSS, and JavaScript.
- `docs/device-recognition.md`: Guide on how device recognition works.
- `docs/code-explanation.md`: This file, explaining the code.
- `.device_recognition_store.json`: JSON file storing account and device data.

## PHP Functions

### Utility Functions

- `getClientIp()`: Retrieves the client's IP address from server variables.
- `normalizeAccountKey(string $raw)`: Normalizes and sanitizes the account key (email).
- `loadStore(string $path)`: Loads the JSON store file, initializing if it doesn't exist.
- `saveStore(string $path, array $store)`: Saves the store array to JSON file with file locking.
- `detectBrowser(string $ua)`: Detects browser from user agent string.
- `detectOs(string $ua)`: Detects operating system from user agent.
- `detectDeviceType(string $ua)`: Detects device type (Desktop, Mobile, Tablet).
- `parseSignals(array $inputSignals, string $ua)`: Parses and validates device signals, falling back to detection if needed.

### Core Logic Functions

- `scoreSignalSimilarity(array $candidate, array $stored)`: Scores how similar two sets of signals are.
- `buildCrossBrowserSignature(array $signals)`: Creates a SHA256 hash signature from stable signals (OS, device type, screen, timezone, language).
- `ipPattern(string $ip)`: Creates an approximate IP pattern for privacy (e.g., 192.168.*.*).
- `buildDeviceLabel(array $signals)`: Creates a human-readable device label (e.g., "Chrome on Windows").
- `idExists(array $store, string $kind, string $id)`: Checks if a USER ID or DEVICE ID already exists globally.
- `generateUniqueId(array $store, string $prefix, string $kind)`: Generates a unique ID with the given prefix, ensuring no collisions.

## Main Logic Flow

1. **POST Request Handling**:
   - Validates email format and length.
   - Parses and validates signals from JSON input.
   - Loads the store from JSON.
   - For the email, ensures a USER ID exists (creates if new).
   - Computes device signature.
   - Checks if signature exists in the global signature_map.
   - If signature exists, checks if the device is already associated with this account.
   - If associated, updates device data and classifies as 'known' or 'suspicious' based on signal similarity.
   - If not associated, adds the existing DEVICE ID to this account.
   - If signature not exists, creates new DEVICE ID and associates it globally.
   - Handles manual regeneration actions.
   - Saves the store.
   - Prepares results for display.

2. **HTML Output**:
   - Displays form for email input.
   - Shows current USER ID and DEVICE ID (read-only).
   - Provides buttons for recognition and manual ID regeneration.
   - Displays recognition results, trusted devices list, and security notes.

## JavaScript

The client-side JavaScript collects device signals:
- Browser, OS, device type from user agent.
- Screen resolution.
- Timezone and language from navigator.
- Sends signals as JSON in hidden form field.

Also handles confirmation dialogs for manual actions.

## Security and Validation

- **Email Validation**: Uses `filter_var($email, FILTER_VALIDATE_EMAIL)` to ensure it's a valid email.
- **Input Sanitization**: Email is trimmed, lowercased, and sanitized.
- **Length Validation**: Email max 120 characters.
- **Signal Validation**: Signals are parsed from JSON and validated as array.
- **File Locking**: Uses `flock` for atomic writes to prevent corruption.
- **Uniqueness Enforcement**: IDs are checked for global uniqueness before generation.
- **Immutability**: IDs are only changed via explicit manual actions.

## Data Storage

Data is stored in `.device_recognition_store.json` with structure:
```json
{
  "global_signature_map": {
    "signature_hash": "dev_unique_id"
  },
  "accounts": {
    "email@example.com": {
      "user_id": "usr_unique_id",
      "devices": {
        "dev_unique_id": {
          "first_seen": "ISO8601",
          "last_seen": "ISO8601",
          "last_ip": "ip_address",
          "label": "Chrome on Windows",
          "signals": {...},
          "signature": "signature_hash",
          "latest_classification": "known"
        }
      }
    }
  }
}
```

## Usage

1. User enters email and submits.
2. System validates email and recognizes device.
3. Displays USER ID, DEVICE ID, and classification.
4. For new/suspicious devices, recommends step-up verification.
5. Manual regeneration allows rotating IDs if needed.

This system ensures that USER IDs are unique per email and DEVICE IDs are unique per device signature, preventing duplicates and maintaining consistency.</content>
<parameter name="filePath">c:\xampp\htdocs\testt\docs\code-explanation.md