# Test

## Employee Application

- Open `employee.php`.
- Select each restaurant position and confirm the correct fields appear.
- Confirm CV is required only for Accountant, Chef, and Restaurant Supervisor.
- Submit a valid application.
- Confirm the form is replaced by a waiting message.
- Try submitting another application from the same device and confirm it is blocked.

## Input Security

- Try HTML or JavaScript in summary, notes, and device change reason.
- Try SQL-like text in long text fields.
- Confirm the system rejects suspicious input.
- Upload invalid file types as CV and confirm they are rejected.
- Rename a non-CV file to `.pdf` and confirm content validation rejects it.

## Admin Review

- Open `admin.php`.
- Try wrong passwords 5 times and confirm login is locked temporarily.
- Log in with valid admin credentials.
- Review a pending application.
- Accept the application and confirm the result is logged or emailed.
- Refuse another application and confirm the refusal result is logged or emailed.

## Email Result

- Check `mail.log`.
- Confirm each email log includes `status_url`.
- Open the `status_url`.
- Confirm accepted applications show the Starting Button.
- Confirm refused applications show the refusal result and admin notes.

## Attendance

- Open the Starting Button from an accepted status page.
- Link the trusted device.
- Record check-in.
- Record check-out.
- Confirm attendance records are saved in `.attendance_store.json`.

## Device Change

- From an accepted employee status page, request a device change.
- Review the request in `admin.php`.
- Accept the request.
- Open the generated new-device link.
- Confirm the new device can be linked only after admin approval.
