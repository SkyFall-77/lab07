"""Lab07 application with constrained input handling; dependency versions stay in requirements.txt."""
import ast
import hmac
import ipaddress
import json
import logging
import math
import operator
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import yaml
from flask import Flask, Response, abort, jsonify, request
from markupsafe import escape


APP_ROOT = Path(__file__).resolve().parent
SETTINGS = yaml.safe_load((APP_ROOT / "config.yaml").read_text(encoding="utf-8"))
DATA_ROOT = Path(os.environ.get("LAB07_DATA_DIR", "/tmp/lab07")).resolve()
DB_PATH = DATA_ROOT / "app.db"
BACKUP_ROOT = DATA_ROOT / "backups"
PUBLIC_ROOT = (APP_ROOT / "public").resolve()
READ_FILES = {"example.txt": PUBLIC_ROOT / "example.txt"}
MAX_NUMBER = 10 ** 12
OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub,
             ast.Mult: operator.mul, ast.Div: operator.truediv}

app = Flask(__name__)
app.config.update(
    DEBUG=False,
    MAX_CONTENT_LENGTH=int(SETTINGS["security"]["max_request_bytes"]),
    SESSION_COOKIE_SECURE=bool(SETTINGS["security"]["session_cookie_secure"]),
    SESSION_COOKIE_HTTPONLY=bool(SETTINGS["security"]["session_cookie_httponly"]),
    SESSION_COOKIE_SAMESITE=SETTINGS["security"]["session_cookie_samesite"],
)
logging.basicConfig(level=logging.INFO)


def get_db():
    return sqlite3.connect(str(DB_PATH), timeout=5)


def initialize_database():
    DATA_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    BACKUP_ROOT.mkdir(exist_ok=True, mode=0o700)
    with closing(get_db()) as connection:
        connection.execute(
            "CREATE TABLE IF NOT EXISTS users "
            "(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, email TEXT NOT NULL)"
        )
        connection.executemany(
            "INSERT OR IGNORE INTO users (id, name, email) VALUES (?, ?, ?)",
            [(1, "alice", "alice@example.test"), (2, "bob", "bob@example.test")],
        )
        connection.commit()


def bounded_argument(name, default="", maximum=4096):
    value = request.args.get(name, default)
    if len(value) > maximum or "\x00" in value:
        abort(400, description="Invalid input")
    return value


@app.before_request
def limit_query_size():
    if len(request.query_string) > app.config["MAX_CONTENT_LENGTH"]:
        abort(413)


@app.after_request
def response_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/")
def index():
    return Response("Lab07 application is running", mimetype="text/plain")


@app.route("/user")
def get_user():
    username = bounded_argument("name", maximum=128)
    with closing(get_db()) as connection:
        rows = connection.execute(
            "SELECT id, name, email FROM users WHERE name = ?", (username,)
        ).fetchall()
    return jsonify(result=rows)


@app.route("/search")
def search():
    query = escape(bounded_argument("q"))
    return Response(f"<h1>Results for: {query}</h1>", mimetype="text/html")


@app.route("/ping")
def ping():
    host = bounded_argument("host", "127.0.0.1", maximum=64)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        abort(400, description="An IP address is required")
    if not address.is_loopback:
        abort(400, description="Only loopback addresses are allowed in this lab")
    try:
        result = subprocess.run(
            ["/usr/bin/ping", "-n", "-c", "1", "-W", "2", str(address)],
            shell=False, capture_output=True, text=True, timeout=4, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return jsonify(error="Network probe unavailable"), 503
    return jsonify(host=str(address), reachable=result.returncode == 0), (200 if result.returncode == 0 else 502)


@app.route("/backup", methods=["POST"])
def backup():
    required = os.environ.get("LAB07_BACKUP_TOKEN", "")
    if not required:
        return jsonify(error="Backup is not configured"), 503
    supplied = request.headers.get("X-Lab-Token", "")
    if not hmac.compare_digest(supplied.encode("utf-8"), required.encode("utf-8")):
        abort(403)
    name = bounded_argument("target", "backup.sqlite3", maximum=64)
    if name != "backup.sqlite3":
        abort(400, description="Unsupported backup name")
    with closing(get_db()) as source:
        with closing(sqlite3.connect(str(BACKUP_ROOT / name), timeout=5)) as destination:
            source.backup(destination)
    return jsonify(backup=name)


@app.route("/read")
def read_file():
    name = bounded_argument("path", "example.txt", maximum=64)
    if name not in READ_FILES:
        abort(400, description="Unsupported file name")
    path = READ_FILES[name].resolve()
    if not path.is_relative_to(PUBLIC_ROOT):
        abort(403)
    try:
        if path.stat().st_size > 8192:
            abort(413)
        data = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        abort(404)
    return Response(data, mimetype="text/plain")


def reject_nonfinite(value):
    raise ValueError("Non-finite JSON numbers are not supported")


def validate_json(value):
    stack = [(value, 0)]
    visited = 0
    while stack:
        item, depth = stack.pop()
        visited += 1
        if depth > 12 or visited > 2048:
            raise ValueError("JSON is too complex")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("Non-finite JSON number")
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return value


@app.route("/load")
def load():
    data = bounded_argument("data", "{}")
    try:
        value = validate_json(json.loads(data, parse_constant=reject_nonfinite))
    except (ValueError, TypeError, RecursionError):
        abort(400, description="Invalid JSON")
    return jsonify(result=value)


def safe_calculate(expression):
    if len(expression) > 128:
        raise ValueError("Expression is too long")
    tree = ast.parse(expression, mode="eval")
    if sum(1 for _ in ast.walk(tree)) > 64:
        raise ValueError("Expression is too complex")

    def bounded_number(value):
        if type(value) not in (int, float) or abs(value) > MAX_NUMBER or not math.isfinite(value):
            raise ValueError("Number is outside the allowed range")
        return value

    def calculate(node, depth=0):
        if depth > 12:
            raise ValueError("Expression is too deep")
        if isinstance(node, ast.Constant):
            return bounded_number(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
            left = calculate(node.left, depth + 1)
            right = calculate(node.right, depth + 1)
            return bounded_number(OPERATORS[type(node.op)](left, right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in (ast.UAdd, ast.USub):
            value = calculate(node.operand, depth + 1)
            return bounded_number(value if isinstance(node.op, ast.UAdd) else -value)
        raise ValueError("Unsupported expression")

    return calculate(tree.body)


@app.route("/calc")
def calc():
    expression = bounded_argument("expr", "1+1", maximum=128)
    try:
        result = safe_calculate(expression)
    except (ValueError, TypeError, SyntaxError, ZeroDivisionError, OverflowError, RecursionError):
        abort(400, description="Invalid arithmetic expression")
    return Response(str(result), mimetype="text/plain")


initialize_database()

if __name__ == "__main__":
    app.run(host=SETTINGS["server"]["host"], port=int(SETTINGS["server"]["port"]),
            debug=False, use_reloader=False)
