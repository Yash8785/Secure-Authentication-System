from flask import Flask, request, jsonify
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt
)
from flask_bcrypt import Bcrypt
import psycopg2
from datetime import timedelta

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "secure-secret-key"
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)

jwt = JWTManager(app)
bcrypt = Bcrypt(app)

# ---------------- DATABASE ----------------
def get_db():
    return psycopg2.connect(
        host="localhost",
        database="auth_db",
        user="authuser",
        password="auth123"
    )

    

# Token blacklist
blacklist = set()

# ---------------- REGISTER ----------------
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data["username"]
    password = data["password"]

    hashed = bcrypt.generate_password_hash(password).decode("utf-8")

    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, password) VALUES (%s, %s)",
            (username, hashed)
        )
        conn.commit()
        return jsonify({"message": "User registered successfully"}), 201
    except:
        return jsonify({"error": "User already exists"}), 409

# ---------------- LOGIN ----------------
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data["username"]
    password = data["password"]

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT password FROM users WHERE username=%s", (username,))
    user = cur.fetchone()

    if user and bcrypt.check_password_hash(user[0], password):
        token = create_access_token(identity=username)
        return jsonify({"message": "Login successful", "token": token})

    return jsonify({"error": "Invalid credentials"}), 401
# ---------------- PROTECTED ----------------
@app.route("/dashboard", methods=["GET"])
@jwt_required()
def dashboard():
    return jsonify({"message": "Access granted to protected dashboard"})

# ---------------- LOGOUT ----------------
@app.route("/logout", methods=["POST"])
@jwt_required()
def logout():
    jti = get_jwt()["jti"]
    blacklist.add(jti)
    return jsonify({"message": "Logged out successfully"})

@jwt.token_in_blocklist_loader
def check_if_token_revoked(jwt_header, jwt_payload):
    return jwt_payload["jti"] in blacklist

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
