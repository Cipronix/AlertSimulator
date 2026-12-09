import sqlite3
import os
from flask import Flask, render_template, request, redirect, url_for, make_response
from datetime import datetime, timezone, timedelta
import logging
from resources import sql_injection_list


log_formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",)
file_handler = logging.FileHandler("server_access.log", encoding="utf-8")
file_handler.setLevel(logging.INFO)
file_handler.setFormatter(log_formatter)
app = Flask(__name__)
app.logger.setLevel(logging.INFO)
app.logger.addHandler(file_handler)




#region HTML BUILD
@app.route('/')
def index():
  return render_template('home.html')

@app.route('/phpadmin.php')
def honeypot():
    ip = request.remote_addr
    app.logger.warning(f'{ip} has hit the honeypot!')
    return render_template('honeypot.html')

@app.route('/login', methods=['GET', 'POST']) 
def login():
    invalid_creds = False
    ip = request.remote_addr
    is_admin = request.cookies.get('admin') == '1'
    current_user = request.cookies.get('username', '')

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        sql_injection_check(ip,username)
        sql_injection_check(ip,password)



        conn = sqlite3.connect('contact.db')
        c = conn.cursor()
        c.execute("SELECT password FROM login WHERE username = ?", (username,))
        row = c.fetchone()
        if row and row[0]:
            c.execute(#this adds the username to the list of attempted usernames by the IP. 
                    """
                    UPDATE iptable
                    SET usernames = CASE
                        WHEN usernames IS NULL OR usernames = '' THEN ?
                        ELSE usernames || ',' || ?
                    END
                    WHERE ip = ?
                    """,
                    (username, username, ip),)
        conn.commit()
        conn.close()
        if row and row[0] == password:
            resp = make_response(redirect(url_for('login')))
            resp.set_cookie('admin', '1', httponly=True, samesite='Lax', max_age=3600)
            resp.set_cookie('username', username, httponly=True, samesite='Lax', max_age=3600)
            app.logger.info(f'ip={ip} has logged in as "{username}"!')
            ip_tracker(ip,"login")
            return resp

        invalid_creds = True
        ip_tracker(ip,"failedlogin")
        app.logger.info(f'ip={ip} has failed to log in as "{username}"!')
    return render_template(
        'login.html',
        invalid_creds=invalid_creds,
        illegal_access=False,
        is_admin=is_admin,
        current_user=current_user,
    )

@app.route('/submit_details', methods=['GET', 'POST']) 
def submit_details():
    ip = request.remote_addr 
    if request.method == 'POST':
        name = request.form['name']
        email = request.form['email']
        message = request.form['message']
        sql_injection_check(ip,name)
        sql_injection_check(ip,email)
        sql_injection_check(ip,message)
        conn = sqlite3.connect('contact.db') 
        cursor = conn.cursor() 
        cursor.execute("INSERT INTO contact (name, email, message) VALUES (?, ?, ?)", (name, email, message)) 
        conn.commit() 
        conn.close() 

    return redirect(url_for('index'))

@app.route('/logout', methods=['POST'])
def logout():
    resp = make_response(redirect(url_for('login')))
    ip = request.remote_addr
    if "username" in request.cookies:
        username = request.cookies.get("username")
        app.logger.info(f'{ip} has logged out from "{username}"!')
    else:
        app.logger.warning(f'{ip} has logged out with no username, possible cookie tampering!')
    resp.delete_cookie('admin')
    resp.delete_cookie('username')
    ip_tracker(ip,"logout")
    return resp
 
@app.route('/view_contacts', methods=['GET']) 
def view_contacts(): 
    if request.cookies.get('admin') == '1':
        conn = sqlite3.connect('contact.db') 
        cursor = conn.cursor() 
        cursor.execute("SELECT * FROM contact") 
        contacts = cursor.fetchall() 
        conn.close() 
        return render_template('contacts.html', contacts=contacts)
    else: 
        return render_template('login.html', invalid_creds=False,illegal_access = True)

@app.after_request
def activity_logger(response):

    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    ip = request.remote_addr
    method = request.method
    path = request.full_path if request.query_string else request.path
    status = response.status_code
    if status == 405:
        app.logger.warning(f'{ip} attempted to connect via {method} method!')
    if status == 404:
        ip_tracker(ip, "404")
        directory_buster_check(ip)
    else:
        ip_tracker(ip, "pass")
    ua = request.headers.get("User-Agent","-")
    if "admin" in request.cookies:
        if "username" in request.cookies:
            username = request.cookies.get("username")
            app.logger.info(f'{ip} method={method} path="{path}" status={status} ua="{ua}" Logged in as "{username}"')
            logged_in_safety_check(ip)
        else:
            app.logger.warning(f'{ip} method={method} path="{path}" status={status} ua="{ua}" User is logged in with no username!"')
        return response

    app.logger.info(f'{ip} method={method} path="{path}" status={status} ua="{ua}"')
    return response

#endregion



#region Detection Logic
def set_current_directory():
    abspath = os.path.abspath(__file__)
    dname = os.path.dirname(abspath)  
    os.chdir(dname)

def init_db():
    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='contact'")
    table_exists = c.fetchone()
    if table_exists: 
        print("Table 'contact' already exists.") 
    else: 
        c.execute(""" 
        CREATE TABLE contact ( 
            id INTEGER PRIMARY KEY, 
            name TEXT NOT NULL, 
            email TEXT NOT NULL, 
            message TEXT NOT NULL 
        ); 
        """) 
        print("Table 'contact' created.") 
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name = 'login'")
    table_exists = c.fetchone()
    if table_exists:
            print("table 'login' found.")
    else:
        c.execute("""
    CREATE TABLE login (
        username TEXT PRIMARY KEY NOT NULL,
        password TEXT NOT NULL
    );
    """)
    c.execute("SELECT name FROM sqlite_master where type ='table' AND name = 'iptable'")
    table_exists = c.fetchone()
    if table_exists:
        print("table 'iptable' found.")
    else:
        c.execute("""
    CREATE TABLE iptable (
        ip TEXT PRIMARY KEY NOT NULL,
        logins TEXT,
        failedlogins TEXT,
        logouts TEXT,
        ratelimits INT,
        alerts INT,
        '404' TEXT,
        usernames TEXT
    );
    """)
    
    conn.commit() 
    conn.close() 

def account_creation():
    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    accounts_dict = {"admin":"password","michael":"forest","abigail":"Abbie123!"}
    for item in accounts_dict:
        username = item
        password = accounts_dict[item]
        c.execute("INSERT OR IGNORE INTO login (username, password) VALUES (? ,?)",(username, password))
    conn.commit()
    conn.close()

def sql_injection_check(ip, string):
    if string in sql_injection_list:
        app.logger.critical(f'{ip} possibly attempting SQL Injection with input="{string}"!')

def ip_tracker(ip, condition):#this function does most of the hard work for behavior tracking, also includes the login checkers 
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    ip = str(ip)
    c.execute("INSERT OR IGNORE INTO iptable (ip) VALUES (?)", (ip,))
    match condition:
        case "login":
            c.execute(
                    """
                    UPDATE iptable
                    SET logins = CASE
                        WHEN logins IS NULL OR logins = '' THEN ?
                        ELSE logins || ',' || ?
                    END
                    WHERE ip = ?
                    """,
                    (now, now, ip),)
            account_spraying_check(ip,c)
            multiple_failed_logins_check(ip, True)
        case "failedlogin":
            c.execute(
                    """
                    UPDATE iptable
                    SET failedlogins = CASE
                        WHEN failedlogins IS NULL OR logins = '' THEN ?
                        ELSE failedlogins || ',' || ?
                    END
                    WHERE ip = ?
                    """,
                    (now, now, ip),)
            account_spraying_check(ip,c)
            multiple_failed_logins_check(ip, False)
        case "logout":
            c.execute(
                    """
                    UPDATE iptable
                    SET logouts = CASE
                        WHEN logouts IS NULL OR logins = '' THEN ?
                        ELSE logouts || ',' || ?
                    END
                    WHERE ip = ?
                    """,
                    (now, now, ip),)
        case "ratelimit":
            pass
        case "pass":
            pass
        case "404":
            c.execute(
                        """
                        UPDATE iptable
                        SET `404` = CASE
                            WHEN `404` IS NULL OR `404` = '' THEN ?
                            ELSE `404` || ',' || ?
                        END
                        WHERE ip = ?
                        """,
                        (now, now, ip),
                    )


    with open("server_access.log", encoding="utf-8") as file:
        lines = [line.rstrip() for line in file if f"{ip} " in line and "CRITICAL" in line]
        alert_count = len(lines)
        c.execute("UPDATE iptable SET alerts = ? WHERE ip = ?",(alert_count, ip,))    
    


    conn.commit()
    conn.close()

def multiple_failed_logins_check(ip, bool): #right now this spams, no need to fix it

    date_format = "%Y-%m-%d %H:%M:%S"
    now = datetime.now()

    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    c.execute("SELECT failedlogins FROM iptable WHERE ip = ?", (ip,))
    row = c.fetchone()
    conn.close
    if not row or not row[0]:
        return
    else:
        loginlist = row[0].split(",")
        if len(loginlist)>10:
            oldest_fail = loginlist[-10]
            oldest_fail_time = datetime.strptime(oldest_fail.strip(), date_format)
            age = now - oldest_fail_time
            if timedelta(0) <= age < timedelta(minutes=10):
                minutes_elapsed = age.total_seconds() / 60
                if bool == False:
                    app.logger.warning(f'{ip} has had 10 failed logins within {minutes_elapsed:.2f} minutes!') #this will additionally trigger on every subsequent attempt and flood the server log on bruteforcing, consider ratelimit for 10 minutes
                if bool == True:
                    app.logger.critical(f"{ip} succesfully logged into account after multiple failed tries, possible brute forcing success!")

def account_spraying_check(ip,c):
    c.execute("SELECT usernames FROM iptable WHERE ip = ?",(ip,)) #this checks how many different accounts an Ip has tried and flags them if its 3 ore more
    row = c.fetchone()
    if row and row[0]:
        attempted = [u.strip() for u in row[0].split(",") if u.strip()]
        unique_usernames = list(dict.fromkeys(attempted))
        if len(unique_usernames) >= 3:
                        app.logger.critical(
                            f"{ip} has tried to log in with {len(unique_usernames)} unique usernames: {unique_usernames}"
                )


def directory_buster_check(ip):
    date_format = "%Y-%m-%d %H:%M:%S"
    now = datetime.now()

    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    c.execute("SELECT `404` FROM iptable WHERE ip = ?", (ip,))
    row = c.fetchone()
    access_check = row[0].split(",")
    if len(access_check)>10:
        oldest_fail = access_check[-10]
        oldest_fail_time = datetime.strptime(oldest_fail.strip(), date_format)
        age = now - oldest_fail_time
        if timedelta(0) <= age < timedelta(minutes=10):
            minutes_elapsed = age.total_seconds() / 60
            app.logger.warning(f'{ip} has hit 404 status code 10 times within {minutes_elapsed:.2f} minutes, possible directory busting.')
            c.execute('UPDATE iptable SET `404` = ? WHERE ip = ?', ("", ip))
            conn.commit()
            conn.close

def logged_in_safety_check(ip):
    conn = sqlite3.connect('contact.db')
    c = conn.cursor()
    c.execute("SELECT logins FROM iptable WHERE ip = ?", (ip,))
    row = c.fetchone()
    conn.close
    if not row or not row[0]:
        app.logger.warning(f'{ip} is logged in without having gone through process, possible cookie tampering!')
        return
    else:
        return
#endregion



#Initialization
if __name__ == "__main__":  
    set_current_directory()
    init_db()
    account_creation()
    app.run(host='0.0.0.0', port=5000, debug=True)
    app.logger.info('Server back online.')
