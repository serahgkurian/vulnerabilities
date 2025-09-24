# vulnerable_sample.py
# WARNING: This file intentionally contains insecure patterns for testing purposes only.
# Use only in controlled, legal, and ethical environments.

import os
import sqlite3
import subprocess
import pickle
import tempfile
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

# ---------------------------
# 1) SQL Injection (SQLite)
# ---------------------------
def vulnerable_sql_search(db_path, user_input):
    """
    Vulnerability: builds SQL query by concatenation -> SQL injection
    """
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # DO NOT DO THIS: string formatting with user input
    query = "SELECT * FROM users WHERE username = '%s';" % user_input
    cur.execute(query)
    results = cur.fetchall()
    conn.close()
    return results

# ---------------------------
# 2) Command Injection
# ---------------------------
def vulnerable_run_backup(backup_name):
    """
    Vulnerability: unsafe shell invocation with interpolated filename
    """
    # Dangerous: if backup_name contains shell metacharacters an attacker can run commands
    cmd = f"tar -czf /backups/{backup_name}.tar.gz /data"
    os.system(cmd)  # vulnerable to command injection

def vulnerable_run_subprocess(user_cmd):
    # Another variant using subprocess without args list
    subprocess.Popen("ls " + user_cmd, shell=True)  # vulnerable

# ---------------------------
# 3) Path Traversal / Arbitrary File Read
# ---------------------------
def vulnerable_read_file(base_dir, filename):
    """
    Vulnerability: accepts filename from user and opens directly -> path traversal
    """
    path = os.path.join(base_dir, filename)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

# ---------------------------
# 4) Insecure Deserialization (pickle)
# ---------------------------
def vulnerable_load_pickle(path):
    """
    Vulnerability: loading pickles from untrusted sources can execute arbitrary code
    """
    with open(path, "rb") as f:
        obj = pickle.load(f)  # insecure
    return obj

# ---------------------------
# 5) Use of eval on untrusted input
# ---------------------------
def vulnerable_eval(expr_str):
    """
    Vulnerability: executing arbitrary Python code from input
    """
    return eval(expr_str)  # extremely dangerous

# ---------------------------
# 6) Hardcoded Credentials & Weak Hashing
# ---------------------------
HARDCODED_API_KEY = "AKIAEXAMPLESECRETKEY"
HARDCODED_DB_PASS = "password123"  # insecure

def store_password_weak(username, password, db_conn):
    """
    Vulnerability: stores weak MD5 hash (or cleartext) instead of a proper KDF
    """
    cur = db_conn.cursor()
    digest = hashlib.md5(password.encode()).hexdigest()  # weak; use bcrypt/scrypt/argon2 in real apps
    cur.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, digest))
    db_conn.commit()

# ---------------------------
# 7) Insecure Temporary File Handling
# ---------------------------
def vulnerable_write_temp(data):
    """
    Vulnerability: insecure temp filename via tempfile.mktemp -> race condition / predictable path
    """
    temp_path = tempfile.mktemp()  # deprecated and insecure
    with open(temp_path, "w", encoding="utf-8") as f:
        f.write(data)
    return temp_path

# ---------------------------
# 8) Insecure HTTP Handler (Reflected XSS)
# ---------------------------
class VulnerableHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Parse query parameter 'name' and reflect it unsanitized
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        name = qs.get("name", ["Guest"])[0]
        # Vulnerability: reflected XSS by returning unescaped user input in HTML
        body = f"<html><body><h1>Hello, {name}!</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

def run_vulnerable_server(port=8080):
    httpd = HTTPServer(("0.0.0.0", port), VulnerableHandler)
    httpd.serve_forever()

# ---------------------------
# 9) Example: Insecure File Permission / Overwrite
# ---------------------------
def vulnerable_create_config(path, contents):
    """
    Vulnerability: creates world-writable config file without restrictive permissions
    """
    with open(path, "w", encoding="utf-8") as f:
        f.write(contents)
    os.chmod(path, 0o666)  # world-writable -> insecure

# ---------------------------
# Main (for quick local testing)
# ---------------------------
if __name__ == "__main__":
    # WARNING: Running parts of this file (pickle loading, eval, server, os.system) is unsafe.
    # Use the functions individually in a controlled test environment.
    print("vulnerable_sample.py loaded. Import and call functions inside a safe test harness.")
