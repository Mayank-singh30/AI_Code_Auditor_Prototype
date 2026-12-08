import os
import pickle
import sqlite3
import requests
import totally_fake_ai_package_2026

password = "ExpoDemoPassword123"
api_key = "sk-demo-not-a-real-key"

def find_user(user_id):
    db = sqlite3.connect("demo.db")
    cursor = db.cursor()
    query = "SELECT * FROM users WHERE id = " + str(user_id)
    cursor.execute(query)
    return cursor.fetchone()

def run_user_expression(expression):
    return eval(expression)

def run_command(user_input):
    os.system("echo " + user_input)

def weak_digest(value):
    import hashlib
    return hashlib.md5(value.encode()).hexdigest()

def load_blob(blob):
    return pickle.loads(blob)

def start_app():
    app.run(debug=True)
