# AlertSimulator

A simple locally hosted webpage with a Python Flask/SQL backend that logs user activity and generates alerts for suspicious activity.

---

First of all, this is a web app. It contains:

- **Home Tab:** A contact form that gets forwarded into a SQLite database once submitted.
- **Contacts:** An authorization-gated list of all the submissions from the home tab.
- **Login:** Login field with predefined accounts.
- **phpadmin.php:** Honeypot path.

## SQLite Database

- **contact table:** Used for the submissions (created on first open).
- **login table:** Used for the admin accounts (passwords are stored in plain text).
- **iptable:** Used for storing information about IPs that interacted with the website.

`server_access.log`: Logs stored for every request made to the website with details (`ip`, `method`, `path`, `status code`, `ua`) (created on first open).

## Functions

### Behavioral Detection

- Too many failed login attempts get flagged.
- Success after a large number of failed attempts gets logged as critical as possible brute-force success.
- SQL Injection attempts get logged (`resources.py` contains the list of payloads for correlation).
- Cookie Tampering: If a user is logged in with abnormal cookies, it gets flagged.
- If an IP is logged in without having interacted with the login flow, it gets flagged.
- Site is BAC vulnerable so we're just trusting the clients to have the right cookies, although it gets flagged in the logs.
- Honeypot path at `phpmyadmin.php` to generate a warning if accessed.
- Directory Buster warning set to 10 `404` responses within 10 minutes.
- Illegal HTTP methods (`PUT`, `DELETE`, `OPTIONS`, etc.) get flagged.
- Account spraying gets flagged as critical.

### Things It Does Not Do

- It does not check user agents for anomalies even if they are logged.
- It does not check for different IPs getting on the same account (impossible travel, etc.).
- It does not limit requests from IPs.
- No DoS or DDoS flags.

### Screenshot of `server_access.log` contents:
![AlertSimulator log screenshot](log%20screenshot.jpeg)
