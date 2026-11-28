from flask import Flask, render_template, request, redirect, url_for, session, flash
from database import get_db, hash_pin, cipher
import os

app = Flask(__name__)
app.secret_key = os.urandom(24) # Required for sessions

# --- ROUTES ---

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        pin = request.form['pin']
        
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        
        if user:
            flash('Username already exists!', 'error')
        else:
            hashed_pin, salt = hash_pin(pin)
            conn.execute('INSERT INTO users (username, salt, pin_hash) VALUES (?, ?, ?)', (username, salt, hashed_pin))
            conn.commit()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        conn.close()
    return render_template('login.html', show_register=True)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        pin = request.form['pin']
        
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        
        if user:
            # 1. CHECK IF ACCOUNT IS LOCKED (Brute-force protection)
            if user['failed_attempts'] >= 3:
                flash('Account Locked due to 3 failed attempts!', 'error')
                conn.close()
                return render_template('login.html', show_register=False)

            # 2. VERIFY PIN
            input_hash, _ = hash_pin(pin, user['salt'])
            
            if input_hash == user['pin_hash']:
                # Success: Reset failed attempts and log in
                conn.execute('UPDATE users SET failed_attempts = 0 WHERE username = ?', (username,))
                conn.commit()
                session['username'] = username
                conn.close()
                return redirect(url_for('dashboard'))
            else:
                # Failure: Increment failed attempts
                conn.execute('UPDATE users SET failed_attempts = failed_attempts + 1 WHERE username = ?', (username,))
                conn.commit()
                flash('Invalid PIN!', 'error')
        else:
            flash('User not found!', 'error')
        conn.close()
    return render_template('login.html', show_register=False)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (session['username'],)).fetchone()
    
    # Fetch and DECRYPT transaction history
    transactions = conn.execute('SELECT * FROM transactions WHERE username = ? ORDER BY id DESC', (session['username'],)).fetchall()
    decrypted_history = []
    for t in transactions:
        try:
            decrypted_text = cipher.decrypt(t['encrypted_details'].encode()).decode()
            decrypted_history.append(decrypted_text)
        except:
            decrypted_history.append("Error decrypting log")
            
    conn.close()
    return render_template('dashboard.html', user=user, history=decrypted_history)

@app.route('/transaction', methods=['POST'])
def transaction():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    action = request.form['action']
    amount = float(request.form['amount'])
    username = session['username']
    
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
    
    if action == 'deposit':
        new_balance = user['balance'] + amount
        log_text = f"Deposited: ${amount:.2f}"
    elif action == 'withdraw':
        if amount > user['balance']:
            flash('Insufficient funds!', 'error')
            conn.close()
            return redirect(url_for('dashboard'))
        new_balance = user['balance'] - amount
        log_text = f"Withdrew: ${amount:.2f}"
        
    # ENCRYPT THE LOG before saving
    encrypted_log = cipher.encrypt(log_text.encode()).decode()
    
    conn.execute('UPDATE users SET balance = ? WHERE username = ?', (new_balance, username))
    conn.execute('INSERT INTO transactions (username, encrypted_details) VALUES (?, ?)', (username, encrypted_log))
    conn.commit()
    conn.close()
    
    flash(f'{action.capitalize()} successful!', 'success')
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)
