# Task

## Project Name

Device-Locked Attendance

## Objective

Build a simple attendance system where each employee can link one work email to one trusted device. After the first successful device linking, the same device can open the daily attendance page directly and record check-in and check-out.

## Main Requirements

- Allow first-time device linking using an employee email.
- Lock each email to one device only.
- Prevent one device from being linked to multiple employee emails.
- Recognize a previously linked trusted device automatically.
- Allow daily check-in and check-out from the trusted device.
- Prevent duplicate check-in for the same day.
- Prevent check-out before check-in.
- Prevent duplicate check-out for the same day.
- Store attendance records in a local JSON file.
- Store linked device data in a local JSON file.
- Log suspicious security events.

## Current Files

- `index.php`: Main application logic and user interface.
- `.device_recognition_store.json`: Stores users, linked devices, device ownership maps, and trusted tokens.
- `.attendance_store.json`: Stores daily check-in and check-out records.
- `security.log`: Stores security-related events.
- `docs/`: Contains supporting documentation.

## Expected User Flow

1. The employee opens the application.
2. If the device is not linked, the employee enters their email.
3. The system collects browser and device signals.
4. The system links the email to the current device.
5. On later visits, the trusted device opens the attendance page directly.
6. The employee records check-in once per UTC day.
7. The employee records check-out after check-in.
8. The system displays today's status, attendance history, and linked device information.
