
import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# SQL Injection vulnerability
@app.route('/user')
def get_user():
    username = request.args.get('username')
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    result = cursor.fetchall()
    return str(result)

# Command Injection vulnerability
@app.route('/ping')
def ping():
    host = request.args.get('host')
    response = os.popen(f"ping -c 1 {host}").read()
    return response

# Insecure use of eval
@app.route('/calc')
def calc():
    expr = request.args.get('expr')
    return str(eval(expr))

if __name__ == '__main__':
    app.run(debug=True)
