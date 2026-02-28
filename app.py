"""
EcoCleanUp Hub - Main Application
COMP639 S1 2026 - Individual Assignment
A web-based community cleanup management system for GreenSteps Initiative.

Name : Sneha Kuriakose
Student ID: 

GenAI Acknowledgement: Gemini and Claude were used to assist in generating 
realistic test data for populate_database.sql and to help structure some 
template layouts. Prompts included: "Generate 20 realistic NZ volunteer 
profiles for a community cleanup web app database" and "Help structure 
Bootstrap navbar with role-based links".
"""

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import os
import re
from datetime import datetime, date
from connect import get_connection

app = Flask(__name__)
app.secret_key = 'ecocleanup_secret_key_2026_greensteps'
app.jinja_env.globals['enumerate'] = enumerate

# Configuration for file uploads
UPLOAD_FOLDER = os.path.join('static', 'uploads')
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024  # 5MB max

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# ─── Helper Functions ────────────────────────────────────────────────────────

def allowed_file(filename):
    """Check if the uploaded file has an allowed extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def validate_password(password):
    """
    Validate password meets requirements:
    - At least 8 characters
    - Contains uppercase letter
    - Contains lowercase letter
    - Contains a digit
    - Contains a special character
    Returns (bool, message)
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit."
    if not re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]]', password):
        return False, "Password must contain at least one special character."
    return True, "Password is valid."


def get_db_connection():
    """Get a database connection."""
    return get_connection()


# ─── Access Control Decorators ───────────────────────────────────────────────

def login_required(f):
    """Decorator to require login for a route."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def role_required(*roles):
    """Decorator to require specific roles for a route."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                flash('Please log in to access this page.', 'warning')
                return redirect(url_for('login'))
            if session.get('role') not in roles:
                flash('You do not have permission to access this page.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def get_unread_notifications():
    """Get unread notifications for the current user."""
    if 'user_id' not in session:
        return []
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT n.notification_id, n.message, n.created_at, e.event_name, e.event_date
        FROM notifications n
        LEFT JOIN events e ON n.event_id = e.event_id
        WHERE n.user_id = %s AND n.is_read = FALSE
        ORDER BY n.created_at DESC
    """, (session['user_id'],))
    notifications = cur.fetchall()
    cur.close()
    conn.close()
    return notifications


# ─── Home & Auth Routes ──────────────────────────────────────────────────────

@app.route('/')
def home():
    """Home page with login and registration links."""
    return render_template('home.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login page for all users (volunteers, event leaders, admins)."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Please enter both username and password.', 'danger')
            return render_template('auth/login.html')

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "SELECT user_id, username, password_hash, full_name, role, status FROM users WHERE username = %s",
            (username,)
        )
        user = cur.fetchone()
        cur.close()
        conn.close()

        if user and check_password_hash(user[2], password):
            if user[5] == 'inactive':
                flash('Your account has been deactivated. Please contact an administrator.', 'danger')
                return render_template('auth/login.html')

            session['user_id'] = user[0]
            session['username'] = user[1]
            session['full_name'] = user[3]
            session['role'] = user[4]

            # Check for unread notifications
            notifications = get_unread_notifications()
            if notifications:
                session['has_notifications'] = True

            flash(f'Welcome back, {user[3]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password. Please try again.', 'danger')

    return render_template('auth/login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registration page for new volunteers only."""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        full_name = request.form.get('full_name', '').strip()
        home_address = request.form.get('home_address', '').strip()
        contact_number = request.form.get('contact_number', '').strip()
        environmental_interests = request.form.get('environmental_interests', '').strip()

        # Validation
        errors = []
        if not all([username, email, password, confirm_password, full_name]):
            errors.append('Please fill in all required fields.')
        if password != confirm_password:
            errors.append('Passwords do not match.')

        valid_pw, pw_msg = validate_password(password)
        if not valid_pw:
            errors.append(pw_msg)

        if not re.match(r'^[^\s@]+@[^\s@]+\.[^\s@]+$', email):
            errors.append('Please enter a valid email address.')

        if errors:
            for e in errors:
                flash(e, 'danger')
            return render_template('auth/register.html', form_data=request.form)

        # Check username uniqueness
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT user_id FROM users WHERE username = %s", (username,))
        if cur.fetchone():
            flash('Username already taken. Please choose a different username.', 'danger')
            cur.close()
            conn.close()
            return render_template('auth/register.html', form_data=request.form)

        # Handle profile image upload
        profile_image = None
        if 'profile_image' in request.files:
            file = request.files['profile_image']
            if file and file.filename and allowed_file(file.filename):
                filename = secure_filename(f"{username}_{file.filename}")
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                profile_image = filename

        # Hash password and insert user
        hashed_password = generate_password_hash(password)
        cur.execute("""
            INSERT INTO users (username, password_hash, full_name, email, contact_number, 
                               home_address, profile_image, environmental_interests, role, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'volunteer', 'active')
            RETURNING user_id
        """, (username, hashed_password, full_name, email, contact_number,
              home_address, profile_image, environmental_interests))
        conn.commit()
        cur.close()
        conn.close()

        flash('Registration successful! Please log in.', 'success')
        return redirect(url_for('login'))

    return render_template('auth/register.html', form_data={})


@app.route('/logout')
@login_required
def logout():
    """Logout the current user."""
    session.clear()
    flash('You have been logged out successfully.', 'info')
    return redirect(url_for('home'))
# ─── Dashboard ───────────────────────────────────────────────────────────────

@app.route('/dashboard')
@login_required
def dashboard():
    """Role-based dashboard redirect."""
    role = session.get('role')
    if role == 'admin':
        return redirect(url_for('admin_dashboard'))
    elif role == 'event_leader':
        return redirect(url_for('leader_dashboard'))
    else:
        return redirect(url_for('volunteer_dashboard'))
