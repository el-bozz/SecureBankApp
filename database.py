import sqlite3
import hashlib
import os
from cryptography.fernet import Fernet

# --- SECURITY KEYS ---
# In a real app, keep this key secret! We generate it once.
ENCRYPTION_KEY = Fernet.generate_key()
cipher = Fernet(ENCRYPTION_KEY)

def get_db():
    conn = sqlite3.connect('bank.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    
    # Users Table (Stores Hashed PINs)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL,
            pin_hash TEXT NOT NULL,
            balance REAL DEFAULT 1000.0,
            failed_attempts INTEGER DEFAULT 0
        )
    ''')
    
    # Transactions Table (Stores Encrypted Logs)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            encrypted_details TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()
    print("Database initialized successfully!")

def hash_pin(pin, salt=None):
    if salt is None:
        salt = os.urandom(16).hex()
    hashed = hashlib.sha256((pin + salt).encode()).hexdigest()
    return hashed, salt

if __name__ == '__main__':
    init_db()
