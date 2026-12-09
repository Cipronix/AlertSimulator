# AlertSimulator
A simple locally hosted webpage with a Python Flask/SQL backend that logs user activity and generates alerts for suspicious activity.
--------------------------------------------------------------------------------------------------------------------------------------
First of all, this is a web app. It contains:
Home Tab: A contact form that gets forwarded into a SQLite database once submitted.
Contacts: An authorization gated list of all the submissions from the home tab.
Login: Login field with predefined acccounts.
phpadmin.php: Honeypot path.

SQLite database: A contact table, used for the submissions. (Created on first open)
login table, used for the admin accounts. Passwords are stored in plain text.

iptable, used for storing information about ips that interacted with the website.

server_access.log: Logs stored for every request made to the website with details (ip, method, path, status code, ua) (Created on first open)

Functions:

Behavioral detection:

Too many failed login attempts get flagged.
Success after a large number of failed attempts -- gets logged as critical as possible brute force success.
SQL Injection attempts -- get logged (resources.py contains the list of payloads for correlation)
Cookie Tampering - If a user is logged in with abnormal cookies, it gets flagged.
If an IP is logged in without having interacted with the login flow, it gets flagged.
Site is BAC vulnerable so we're just trusting the clients to have the right cookies, altough it gets flagged in the logs.
Honeypot path at phpadmin.php to generate a warning if accessed.
Directory Buster warning set to 10 404 responses within 10 minutes. 
Illegal HTTP methods (PUT,DELETE,OPTIONS etc) get flagged.
Account spraying gets flagged as critical.

Things it does not do:

It does not check user agents for anomalies even if they are logged.
It does not check for different IP's getting on the same account (Impossible travel, etc)
It does not limit requests from IP's
No DOS or DDOS flags.
