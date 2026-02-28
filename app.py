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
