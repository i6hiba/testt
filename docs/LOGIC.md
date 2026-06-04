# Logic

## Main Files

- `index.php`: shared application logic, views, validation, storage, email, and attendance.
- `employee.php`: employee entry point.
- `admin.php`: admin entry point.
- `send_mail.ps1`: SMTP email sender used when SMTP environment variables are configured.

## Data Storage

- `.job_applications_store.json`: applications and device change requests.
- `.device_recognition_store.json`: trusted devices and device ownership.
- `.attendance_store.json`: attendance records.
- `mail.log`: email delivery logs.
- `security.log`: security events.

## Validation

- CSRF token is required for POST forms.
- Text inputs are cleaned before use.
- CV and note fields reject HTML, scripts, SQL-like commands, and suspicious repeated input.
- CV upload is allowed only for `pdf`, `doc`, and `docx`.
- Uploaded CV content is checked against the file extension.
- Phone number is validated based on selected country code.
- Restaurant position must exist in the predefined position list.

## Security

- Admin page is separated from employee navigation.
- Admin login is rate-limited after repeated failed attempts.
- Sensitive files are blocked by `.htaccess`.
- Uploaded CV folder blocks script execution.
- Output is escaped with `htmlspecialchars`.
- Security headers are sent by PHP and `.htaccess`.

## Device Rules

- Each device can submit only one application.
- Device matching uses installation ID, device fingerprint, signature, and signal score.
- Accepted employees can request a device change.
- Admin approval is required before linking a new device.

## Email Logic

- Acceptance and refusal emails contain a private status link.
- If SMTP is configured, email is sent through `send_mail.ps1`.
- If real email delivery fails, the message is logged in `mail.log`.
