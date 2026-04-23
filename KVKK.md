# KVKK Overview and Implementation Guide

KVKK stands for "Kisisel Verilerin Korunmasi Kanunu" (Law on the Protection of Personal Data), which is Turkey's main data protection law.

It is often compared to the EU's GDPR and serves a similar purpose: protecting individuals' personal data and regulating how organizations collect, use, store, and share that data.

## Detailed Explanation

### 1. What KVKK Is

KVKK is Law No. 6698, enacted in 2016 in Turkey.

Its goals are to:
- Protect fundamental rights and freedoms, especially privacy.
- Regulate how personal data is processed.
- Set obligations for organizations handling data.

### 2. What Counts as Personal Data

Under KVKK, personal data means any information that identifies or can identify a person.

Examples:
- Name, surname
- ID number (TC Kimlik No)
- Phone number, email
- Address
- IP address
- Photos, videos

#### Special Categories (Sensitive Data)

These are more strictly protected:
- Health data
- Biometric/genetic data
- Religion, political opinions
- Criminal records
- Sexual life

### 3. Key Principles of Data Processing

Organizations must follow these principles when handling data:
- Lawfulness and fairness
- Accuracy and being up to date
- Specific, clear purpose
- Limited and proportional use
- Retention only as long as necessary

### 4. Legal Bases for Processing Data

Data can only be processed if one of these applies:
- Explicit consent from the individual
- Required by law
- Necessary for a contract
- Protection of life/physical integrity
- Legitimate interests (with limitations)
- Publicly available data (limited scope)

### 5. Rights of Individuals (Data Subjects)

People have strong rights under KVKK:
- Learn whether their data is processed
- Request access to their data
- Ask for correction or deletion
- Object to processing
- Request compensation if harmed

### 6. Obligations for Organizations (Data Controllers)

Companies and institutions must:
- Inform users (privacy notice, also called aydinlatma metni)
- Obtain consent when required
- Ensure data security
- Register with VERBIS (Data Controllers Registry)
- Report data breaches
- Limit data usage to purpose

### 7. Authority: KVKK Institution

The law is enforced by:
- Kisisel Verileri Koruma Kurumu (KVKK Authority)

It supervises compliance and issues fines.

### 8. Penalties

Non-compliance can lead to:
- Administrative fines (can be significant)
- Criminal liability in serious cases
- Reputational damage

### 9. KVKK vs GDPR (Quick Comparison)

| Feature | KVKK (Turkey) | GDPR (EU) |
|---|---|---|
| Year | 2016 | 2018 |
| Scope | Turkey | EU |
| Consent | Required | Required |
| Data Rights | Strong | Very strong |
| Enforcement | KVKK Authority | EU DPAs |

## Summary (Short Version)

- KVKK is Turkey's data protection law (Law No. 6698).
- It regulates how personal data is collected, processed, stored, and shared.
- It protects individuals' privacy rights.
- Organizations must follow strict rules and obtain consent when needed.
- Individuals have rights like access, correction, and deletion of their data.
- Violations can result in fines and legal consequences.

## Practical KVKK Implementation in Apps

### 1. Start with "What Data Do You Collect?"

Before writing code, map your data.

Ask yourself:
- What personal data do we collect? (email, phone, location, IP, etc.)
- Why do we collect it?
- Where is it stored?
- Who can access it?

This is called a data inventory, and it is the foundation of KVKK compliance.

### 2. Define Your Legal Basis

For each type of data, decide why you are allowed to process it:
- Explicit consent (most common for apps)
- Contract necessity (e.g., user account)
- Legal obligation

If you rely on consent, it must be:
- Freely given
- Specific
- Informed
- Clearly affirmative (no pre-checked boxes)

### 3. Create Required Documents

#### A. Privacy Notice (Aydinlatma Metni)

Must clearly explain:
- Who you are (data controller)
- What data you collect
- Why you collect it
- How long you keep it
- User rights

This must be shown before or at the time of data collection.

#### B. Explicit Consent Text (Acik Riza Metni)

If needed, keep it separate from the privacy notice.

Examples:
- Marketing emails
- Sharing data with third parties

Do not bundle consent into one checkbox; keep it granular.

### 4. Build KVKK Into Your App UX

Your app should include:

Consent mechanisms:
- Clear checkboxes (not pre-ticked)
- Separate consents (e.g., marketing vs core service)

User controls:
- View their data
- Edit their data
- Delete their account (very important)

Cookie consent (if web/app uses tracking):
- Inform users about cookies
- Get consent for non-essential ones

### 5. Ensure Data Security

You are legally responsible for protecting data.

Minimum expectations:
- Encrypt sensitive data
- Use HTTPS
- Role-based access (not everyone sees everything)
- Secure databases
- Regular security testing

If there is a data breach, you must report it.

### 6. Data Minimization and Retention

Do not collect "just in case" data.

- Only collect what you need
- Delete data when it is no longer necessary

Example:
- If a user deletes their account, data should be erased (unless legally required to keep it)

### 7. Register with VERBIS (If Required)

Depending on your company size and activity, you may need to register in:
- VERBIS (Data Controllers Registry)

Small startups sometimes have exemptions, but do not assume; check.

### 8. Third-Party Services (Critical)

If you use services like:
- Firebase
- Google Analytics
- AWS
- Stripe

You must:
- Ensure they comply with KVKK
- Inform users about data transfers abroad
- Possibly get explicit consent for international transfer

### 9. Be Ready for User Requests

Users can ask:
- "What data do you have about me?"
- "Delete my data"

You must respond within 30 days.

Build a simple internal process for this.

## Common Mistakes to Avoid

- No privacy policy
- Pre-ticked consent boxes
- Collecting unnecessary data
- No delete account option
- Ignoring third-party data sharing
- Mixing consent with terms and conditions

## Simple Checklist (Quick View)

Before launch, make sure:
- Data inventory created
- Privacy notice written
- Consent flows implemented
- Security measures in place
- User data controls exist
- Third-party tools reviewed
- VERBIS checked

## Simple Summary

To follow KVKK in your app:

Be transparent, collect minimal data, get proper consent, protect data, and give users control.