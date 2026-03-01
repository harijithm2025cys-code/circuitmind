"""
CircuitMind Backend — Flask + SQLite
Handles: User Registration, Login, Cart, Orders
"""
from flask import Flask, request, jsonify, send_from_directory, g
import sqlite3, hashlib, hmac, os, json, time, secrets, re
from functools import wraps
from datetime import datetime

app = Flask(__name__, static_folder='static')
app.config['SECRET_KEY'] = secrets.token_hex(32)
DB_PATH = os.path.join(os.path.dirname(__file__), 'circuitmind.db')

# ─── CORS (manual, no flask-cors needed) ────────────────────────────────────
@app.after_request
def add_cors(response):
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
    return response

@app.route('/<path:p>', methods=['OPTIONS'])
@app.route('/', methods=['OPTIONS'])
def options(p=''):
    return jsonify({}), 200

# ─── DATABASE ────────────────────────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db

@app.teardown_appcontext
def close_db(e=None):
    db = g.pop('db', None)
    if db: db.close()

def init_db():
    with app.app_context():
        db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT    NOT NULL,
                email       TEXT    NOT NULL UNIQUE,
                phone       TEXT,
                password    TEXT    NOT NULL,
                address     TEXT,
                city        TEXT,
                state       TEXT,
                pin         TEXT,
                country     TEXT    DEFAULT 'IN',
                created_at  TEXT    DEFAULT (datetime('now')),
                last_login  TEXT
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token       TEXT    PRIMARY KEY,
                user_id     INTEGER NOT NULL,
                created_at  TEXT    DEFAULT (datetime('now')),
                expires_at  TEXT    NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS cart (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL,
                product_id  INTEGER NOT NULL,
                qty         INTEGER NOT NULL DEFAULT 1,
                added_at    TEXT    DEFAULT (datetime('now')),
                UNIQUE(user_id, product_id),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS orders (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ref         TEXT    NOT NULL UNIQUE,
                user_id     INTEGER NOT NULL,
                items       TEXT    NOT NULL,
                subtotal    REAL    NOT NULL,
                discount    REAL    DEFAULT 0,
                shipping    REAL    DEFAULT 0,
                total       REAL    NOT NULL,
                address     TEXT    NOT NULL,
                payment     TEXT    DEFAULT 'cod',
                status      TEXT    DEFAULT 'pending',
                notes       TEXT,
                created_at  TEXT    DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        """)
        db.commit()
        db.close()
        print("✅ Database initialized:", DB_PATH)

# ─── AUTH HELPERS ────────────────────────────────────────────────────────────
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260000)
    return f"{salt}${hashed.hex()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        salt, hashed = stored.split('$', 1)
        check = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 260000)
        return hmac.compare_digest(check.hex(), hashed)
    except Exception:
        return False

def create_session(db, user_id: int) -> str:
    token = secrets.token_urlsafe(48)
    expires = datetime.fromtimestamp(time.time() + 7 * 86400).isoformat()  # 7 days
    db.execute("DELETE FROM sessions WHERE user_id=? AND expires_at < datetime('now')", (user_id,))
    db.execute("INSERT INTO sessions(token, user_id, expires_at) VALUES(?,?,?)", (token, user_id, expires))
    db.commit()
    return token

def get_current_user(db, token: str):
    if not token:
        return None
    row = db.execute(
        "SELECT u.* FROM users u JOIN sessions s ON u.id=s.user_id "
        "WHERE s.token=? AND s.expires_at > datetime('now')",
        (token,)
    ).fetchone()
    return row

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        db = get_db()
        user = get_current_user(db, token)
        if not user:
            return jsonify({"error": "Unauthorized. Please login."}), 401
        g.current_user = user
        return f(*args, **kwargs)
    return decorated

def validate_email(email: str) -> bool:
    return bool(re.match(r'^[^@]+@[^@]+\.[^@]+$', email.strip()))

# ─── ROUTES ─────────────────────────────────────────────────────────────────

# Serve frontend
@app.route('/')
def index():
    return send_from_directory('static', 'index.html')

@app.route('/api/status')
def status():
    return jsonify({"status": "ok", "service": "CircuitMind API", "version": "1.0"})

# ── REGISTER ──────────────────────────────────────────────────────────────────
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    name    = (data.get('name') or '').strip()
    email   = (data.get('email') or '').strip().lower()
    phone   = (data.get('phone') or '').strip()
    password = data.get('password') or ''
    address = (data.get('address') or '').strip()
    city    = (data.get('city') or '').strip()
    state   = (data.get('state') or '').strip()
    pin     = (data.get('pin') or '').strip()
    country = (data.get('country') or 'IN').strip()

    # Validate
    errors = {}
    if not name or len(name) < 2:
        errors['name'] = 'Name must be at least 2 characters'
    if not validate_email(email):
        errors['email'] = 'Enter a valid email address'
    if len(password) < 6:
        errors['password'] = 'Password must be at least 6 characters'
    if phone and len(phone) < 7:
        errors['phone'] = 'Enter a valid phone number'
    if errors:
        return jsonify({"error": "Validation failed", "fields": errors}), 422

    db = get_db()
    # Check duplicate email
    if db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
        return jsonify({"error": "Email already registered", "fields": {"email": "This email is already in use"}}), 409

    hashed = hash_password(password)
    cur = db.execute(
        "INSERT INTO users(name,email,phone,password,address,city,state,pin,country) VALUES(?,?,?,?,?,?,?,?,?)",
        (name, email, phone, hashed, address, city, state, pin, country)
    )
    db.commit()
    user_id = cur.lastrowid

    token = create_session(db, user_id)
    user = db.execute("SELECT id,name,email,phone,address,city,state,pin,country,created_at FROM users WHERE id=?", (user_id,)).fetchone()

    return jsonify({
        "message": f"Welcome to CircuitMind, {name}! 🎉",
        "token": token,
        "user": dict(user)
    }), 201

# ── LOGIN ──────────────────────────────────────────────────────────────────────
@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    email    = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 422

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not user or not verify_password(password, user['password']):
        return jsonify({"error": "Invalid email or password"}), 401

    # Update last_login
    db.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user['id'],))
    db.commit()

    token = create_session(db, user['id'])
    safe_user = {
        'id': user['id'], 'name': user['name'], 'email': user['email'],
        'phone': user['phone'], 'address': user['address'],
        'city': user['city'], 'state': user['state'],
        'pin': user['pin'], 'country': user['country']
    }
    return jsonify({
        "message": f"Welcome back, {user['name']}! ⚡",
        "token": token,
        "user": safe_user
    })

# ── LOGOUT ────────────────────────────────────────────────────────────────────
@app.route('/api/logout', methods=['POST'])
@require_auth
def logout():
    token = request.headers.get('Authorization', '').replace('Bearer ', '')
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token=?", (token,))
    db.commit()
    return jsonify({"message": "Logged out successfully"})

# ── ME (get current user profile) ────────────────────────────────────────────
@app.route('/api/me', methods=['GET'])
@require_auth
def me():
    u = g.current_user
    return jsonify({
        'id': u['id'], 'name': u['name'], 'email': u['email'],
        'phone': u['phone'], 'address': u['address'],
        'city': u['city'], 'state': u['state'],
        'pin': u['pin'], 'country': u['country'],
        'created_at': u['created_at']
    })

# ── UPDATE PROFILE ────────────────────────────────────────────────────────────
@app.route('/api/me', methods=['PUT'])
@require_auth
def update_profile():
    data = request.get_json() or {}
    user = g.current_user
    db = get_db()
    db.execute(
        "UPDATE users SET name=?,phone=?,address=?,city=?,state=?,pin=?,country=? WHERE id=?",
        (
            data.get('name', user['name']),
            data.get('phone', user['phone']),
            data.get('address', user['address']),
            data.get('city', user['city']),
            data.get('state', user['state']),
            data.get('pin', user['pin']),
            data.get('country', user['country']),
            user['id']
        )
    )
    db.commit()
    return jsonify({"message": "Profile updated"})

# ── CART ──────────────────────────────────────────────────────────────────────
@app.route('/api/cart', methods=['GET'])
@require_auth
def get_cart():
    db = get_db()
    rows = db.execute("SELECT product_id, qty FROM cart WHERE user_id=?", (g.current_user['id'],)).fetchall()
    return jsonify({"cart": [{"id": r['product_id'], "qty": r['qty']} for r in rows]})

@app.route('/api/cart', methods=['POST'])
@require_auth
def add_to_cart():
    data = request.get_json() or {}
    product_id = data.get('product_id')
    qty = int(data.get('qty', 1))
    if not product_id:
        return jsonify({"error": "product_id required"}), 422
    db = get_db()
    existing = db.execute("SELECT id, qty FROM cart WHERE user_id=? AND product_id=?",
                          (g.current_user['id'], product_id)).fetchone()
    if existing:
        new_qty = existing['qty'] + qty
        db.execute("UPDATE cart SET qty=? WHERE id=?", (new_qty, existing['id']))
    else:
        db.execute("INSERT INTO cart(user_id,product_id,qty) VALUES(?,?,?)",
                   (g.current_user['id'], product_id, qty))
    db.commit()
    return jsonify({"message": "Added to cart", "product_id": product_id})

@app.route('/api/cart/<int:product_id>', methods=['PUT'])
@require_auth
def update_cart_qty(product_id):
    data = request.get_json() or {}
    qty = int(data.get('qty', 1))
    db = get_db()
    if qty <= 0:
        db.execute("DELETE FROM cart WHERE user_id=? AND product_id=?", (g.current_user['id'], product_id))
    else:
        db.execute("UPDATE cart SET qty=? WHERE user_id=? AND product_id=?",
                   (qty, g.current_user['id'], product_id))
    db.commit()
    return jsonify({"message": "Cart updated"})

@app.route('/api/cart/<int:product_id>', methods=['DELETE'])
@require_auth
def remove_from_cart(product_id):
    db = get_db()
    db.execute("DELETE FROM cart WHERE user_id=? AND product_id=?", (g.current_user['id'], product_id))
    db.commit()
    return jsonify({"message": "Removed from cart"})

@app.route('/api/cart/clear', methods=['DELETE'])
@require_auth
def clear_cart_db():
    db = get_db()
    db.execute("DELETE FROM cart WHERE user_id=?", (g.current_user['id'],))
    db.commit()
    return jsonify({"message": "Cart cleared"})

# ── ORDERS ─────────────────────────────────────────────────────────────────────
@app.route('/api/orders', methods=['POST'])
@require_auth
def place_order():
    data = request.get_json() or {}
    user = g.current_user
    items    = data.get('items', [])       # [{id, name, qty, price}]
    subtotal = float(data.get('subtotal', 0))
    discount = float(data.get('discount', 0))
    shipping = float(data.get('shipping', 0))
    total    = float(data.get('total', 0))
    address  = data.get('address', '')
    payment  = data.get('payment', 'cod')
    notes    = data.get('notes', '')

    if not items:
        return jsonify({"error": "No items in order"}), 422
    if not address:
        return jsonify({"error": "Delivery address is required"}), 422

    ref = f"CM-{int(time.time())}-{secrets.token_hex(3).upper()}"
    db = get_db()
    db.execute(
        "INSERT INTO orders(ref,user_id,items,subtotal,discount,shipping,total,address,payment,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (ref, user['id'], json.dumps(items), subtotal, discount, shipping, total, address, payment, notes)
    )
    # Clear cart after order
    db.execute("DELETE FROM cart WHERE user_id=?", (user['id'],))
    db.commit()

    return jsonify({
        "message": "Order placed successfully! 🎉",
        "ref": f"#CM-{ref.split('-')[1][-4:]}",
        "full_ref": ref,
        "total": total
    }), 201

@app.route('/api/orders', methods=['GET'])
@require_auth
def get_orders():
    db = get_db()
    rows = db.execute(
        "SELECT id,ref,items,subtotal,discount,shipping,total,address,payment,status,notes,created_at "
        "FROM orders WHERE user_id=? ORDER BY created_at DESC",
        (g.current_user['id'],)
    ).fetchall()
    orders = []
    for r in rows:
        o = dict(r)
        o['items'] = json.loads(o['items'])
        orders.append(o)
    return jsonify({"orders": orders})

# ── ADMIN ENDPOINTS ────────────────────────────────────────────────────────────
@app.route('/api/admin/users', methods=['GET'])
def admin_users():
    # Simple admin check via query param secret (demo only)
    if request.args.get('secret') != app.config['SECRET_KEY'][:16]:
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    rows = db.execute("SELECT id,name,email,phone,city,country,created_at,last_login FROM users ORDER BY created_at DESC").fetchall()
    return jsonify({"users": [dict(r) for r in rows], "count": len(rows)})

@app.route('/api/admin/orders', methods=['GET'])
def admin_orders():
    if request.args.get('secret') != app.config['SECRET_KEY'][:16]:
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    rows = db.execute(
        "SELECT o.*,u.name,u.email FROM orders o JOIN users u ON o.user_id=u.id ORDER BY o.created_at DESC"
    ).fetchall()
    orders = []
    for r in rows:
        o = dict(r)
        o['items'] = json.loads(o.get('items','[]'))
        orders.append(o)
    return jsonify({"orders": orders, "count": len(orders)})

@app.route('/api/admin/stats', methods=['GET'])
def admin_stats():
    if request.args.get('secret') != app.config['SECRET_KEY'][:16]:
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    users_count  = db.execute("SELECT COUNT(*) as c FROM users").fetchone()['c']
    orders_count = db.execute("SELECT COUNT(*) as c FROM orders").fetchone()['c']
    revenue      = db.execute("SELECT SUM(total) as s FROM orders WHERE status != 'cancelled'").fetchone()['s'] or 0
    pending      = db.execute("SELECT COUNT(*) as c FROM orders WHERE status='pending'").fetchone()['c']
    return jsonify({
        "users": users_count,
        "orders": orders_count,
        "revenue": round(revenue, 2),
        "pending": pending
    })


@app.route('/api/admin/clear-logins', methods=['POST'])
def admin_clear_logins():
    """Clear all active login sessions (tokens) from the database."""
    if request.args.get('secret') != app.config['SECRET_KEY'][:16]:
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    cur = db.execute("SELECT COUNT(*) as c FROM sessions")
    count = cur.fetchone()['c']
    db.execute("DELETE FROM sessions")
    db.commit()
    return jsonify({"cleared": count, "message": "All login sessions cleared"})

if __name__ == '__main__':
    init_db()
    print("🚀 CircuitMind API running on http://localhost:5000")
    print(f"🔑 Admin secret (first 16 chars): {app.config['SECRET_KEY'][:16]}")
    app.run(debug=True, host='0.0.0.0', port=5000)
