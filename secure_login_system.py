from flask import Flask, request, redirect, session, render_template_string
import sqlite3
import bcrypt
import pyotp

app = Flask(__name__)
app.secret_key = "super_secret_key_123"

# Database Setup
conn = sqlite3.connect("users.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password BLOB,
    secret TEXT
)
""")
conn.commit()

# Home
@app.route('/')
def home():
    if 'user' in session:
        return f"""
        <h2>Welcome {session['user']}</h2>
        <a href='/logout'>Logout</a>
        """
    return """
    <h2>Secure Login System</h2>
    <a href='/register'>Register</a><br><br>
    <a href='/login'>Login</a>
    """

# Register
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username'].strip()
        password = request.form['password']

        if len(username) < 3:
            return "Username must be at least 3 characters"

        if len(password) < 6:
            return "Password must be at least 6 characters"

        hashed = bcrypt.hashpw(
            password.encode(),
            bcrypt.gensalt()
        )

        secret = pyotp.random_base32()

        try:
            cursor.execute(
                "INSERT INTO users(username,password,secret) VALUES(?,?,?)",
                (username, hashed, secret)
            )
            conn.commit()

            totp = pyotp.TOTP(secret)

            return f"""
            Registration Successful!<br><br>
            Your 2FA Secret Key:<br>
            <b>{secret}</b><br><br>
            Current OTP (Demo): <b>{totp.now()}</b><br><br>
            <a href='/login'>Go To Login</a>
            """

        except:
            return "Username already exists"

    return """
    <h2>Register</h2>
    <form method='POST'>
    Username:<br>
    <input name='username'><br><br>

    Password:<br>
    <input type='password' name='password'><br><br>

    <button type='submit'>Register</button>
    </form>
    """

# Login Step 1
@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        cursor.execute(
            "SELECT password,secret FROM users WHERE username=?",
            (username,)
        )

        user = cursor.fetchone()

        if user:

            stored_hash = user[0]

            if bcrypt.checkpw(
                password.encode(),
                stored_hash
            ):

                session['temp_user'] = username
                session['secret'] = user[1]

                return redirect('/verify')

        return "Invalid Credentials"

    return """
    <h2>Login</h2>

    <form method='POST'>

    Username:<br>
    <input name='username'><br><br>

    Password:<br>
    <input type='password' name='password'><br><br>

    <button type='submit'>Login</button>

    </form>
    """

# 2FA Verification
@app.route('/verify', methods=['GET', 'POST'])
def verify():

    if 'temp_user' not in session:
        return redirect('/login')

    if request.method == 'POST':

        otp = request.form['otp']

        totp = pyotp.TOTP(session['secret'])

        if totp.verify(otp):

            session['user'] = session['temp_user']

            session.pop('temp_user')
            session.pop('secret')

            return redirect('/')

        return "Invalid OTP"

    totp = pyotp.TOTP(session['secret'])

    return f"""
    <h2>Two Factor Authentication</h2>

    Demo OTP: <b>{totp.now()}</b><br><br>

    <form method='POST'>

    Enter OTP:<br>
    <input name='otp'><br><br>

    <button type='submit'>Verify</button>

    </form>
    """

# Logout
@app.route('/logout')
def logout():

    session.clear()

    return redirect('/')

if __name__ == "__main__":
    app.run(debug=True)