# Test

## Test Scope

These tests verify the current Device-Locked Attendance behavior in `index.php`.

## Manual Test Cases

### 1. First-Time Device Linking

Steps:

1. Open the application in a browser.
2. Enter a valid work email.
3. Click `Link This Device`.

Expected result:

- The device is linked successfully.
- The daily attendance page appears.
- A user and device entry are saved in `.device_recognition_store.json`.

### 2. Automatic Trusted Device Recognition

Steps:

1. Close and reopen the application using the same browser.

Expected result:

- The system recognizes the trusted device.
- The daily attendance page opens without entering the email again.

### 3. Daily Check-In

Steps:

1. Open the daily attendance page from the trusted device.
2. Click `Record Check-in`.

Expected result:

- Check-in is recorded successfully.
- A new record is saved in `.attendance_store.json`.
- The check-in button becomes disabled for the current UTC day.

### 4. Duplicate Check-In Block

Steps:

1. After check-in is already recorded, try to record check-in again.

Expected result:

- The system blocks the duplicate check-in.
- No duplicate attendance record is created.

### 5. Check-Out

Steps:

1. Record check-in first.
2. Click `Record Check-out`.

Expected result:

- Check-out is recorded successfully.
- The existing attendance record is updated.
- The check-out button becomes disabled.

### 6. Check-Out Before Check-In Block

Steps:

1. Open the attendance page on a new UTC day.
2. Try to check out before checking in.

Expected result:

- The check-out button is disabled.
- The system does not create a check-out without check-in.

### 7. Same Device With Different Email

Steps:

1. Clear the trusted cookie but keep browser local storage.
2. Open the application from the same browser.
3. Try to link a different email.

Expected result:

- The system rejects the attempt.
- A security event is written to `security.log`.

### 8. Same Email From Different Device

Steps:

1. Open the application from a different browser or device.
2. Try to link an email that is already linked to another device.

Expected result:

- The system rejects the second device.
- A security event is written to `security.log`.

## Syntax Check

Run:

```powershell
C:\xampp\php\php.exe -l index.php
```

Expected result:

```text
No syntax errors detected in index.php
```
