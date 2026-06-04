# Task

Build a restaurant hiring and attendance system with separate employee and admin flows.

## Employee Flow

- The applicant opens `employee.php`.
- The applicant selects a restaurant position.
- The form changes based on the selected position:
  - Accountant, Chef, and Restaurant Supervisor require CV upload and experience summary.
  - Cleaner, Waiter, Cashier, and Delivery Driver do not require CV.
- The system validates the application and blocks duplicate applications from the same device.
- After submission, the applicant only sees a waiting message.
- Acceptance or refusal is sent by email through a private status link.
- If accepted, the employee can open the attendance setup page from the status page.

## Admin Flow

- The admin opens `admin.php`.
- The admin logs in and reviews applications.
- The admin can accept or refuse an application and add notes.
- The system sends or logs the email result.
- The admin can review device change requests.

## Attendance Flow

- Only accepted employees can link a trusted device.
- The employee can check in and check out from the linked device.
- The attendance page checks the employee location and shows inside/outside location status.
