#!/usr/bin/env python3
"""Exercise fixed lab07 routes in an isolated temporary database. Ping is mocked."""
import importlib.metadata
import importlib.util
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch


def main():
    root = Path(__file__).resolve().parents[1]
    results = []

    def check(name, condition):
        results.append({"check": name, "passed": bool(condition)})

    with tempfile.TemporaryDirectory(prefix="lab07-route-check-") as temporary:
        folder = Path(temporary)
        source = folder / "application"
        source.mkdir()
        for name in ("app.py", "config.yaml"):
            shutil.copyfile(root / "vulnerable-app" / name, source / name)
        shutil.copytree(root / "vulnerable-app/public", source / "public")
        token = secrets.token_urlsafe(32)
        with patch.dict(os.environ, {"LAB07_DATA_DIR": str(folder / "data"), "LAB07_BACKUP_TOKEN": token}):
            spec = importlib.util.spec_from_file_location("lab07_verified_app", source / "app.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            client = module.app.test_client()
            check("HTTP root and debug disabled", client.get("/").status_code == 200 and not module.app.debug)
            normal = client.get("/user", query_string={"name": "alice"})
            check("SQL normal lookup", normal.status_code == 200 and len(normal.get_json()["result"]) == 1)
            injected = client.get("/user", query_string={"name": "' OR 1=1 --"})
            check("SQL injection does not return all rows", injected.status_code == 200 and injected.get_json()["result"] == [])
            xss = client.get("/search", query_string={"q": "<script>alert(1)</script>"})
            check("HTML input is escaped", xss.status_code == 200 and b"<script>" not in xss.data and b"&lt;script&gt;" in xss.data)
            with patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as runner:
                ping = client.get("/ping", query_string={"host": "127.0.0.1"})
                check("Ping uses separate arguments without shell (mock)", ping.status_code == 200 and
                      runner.call_args.kwargs["shell"] is False and runner.call_args.args[0][-1] == "127.0.0.1")
                runner.reset_mock()
                bad = client.get("/ping", query_string={"host": "127.0.0.1; id"})
                check("Command injection rejected before process launch", bad.status_code == 400 and not runner.called)
                bad = client.get("/ping", query_string={"host": "169.254.169.254"})
                check("Non-loopback network target rejected", bad.status_code == 400 and not runner.called)
            check("Public file remains readable", client.get("/read").status_code == 200)
            for name in ("/etc/passwd", "../config.yaml", "../../etc/passwd"):
                check("File path rejected: " + name, client.get("/read", query_string={"path": name}).status_code == 400)
            allowed = source / "public/example.txt"
            original = allowed.read_bytes()
            outside = folder / "outside.txt"
            outside.write_text("outside file")
            allowed.unlink()
            allowed.symlink_to(outside)
            check("Symlink outside the public directory rejected", client.get("/read").status_code == 403)
            allowed.unlink()
            allowed.write_bytes(original)
            data = client.get("/load", query_string={"data": '{"answer":42}'})
            check("JSON deserialization works", data.status_code == 200 and data.get_json()["result"] == {"answer": 42})
            check("Old pickle payload format rejected", client.get("/load", query_string={"data": "8004950b000000000000008c077061796c6f6164942e"}).status_code == 400)
            check("Deep JSON rejected", client.get("/load", query_string={"data": "[" * 20 + "0" + "]" * 20}).status_code == 400)
            check("Non-finite JSON rejected", client.get("/load", query_string={"data": "1e999"}).status_code == 400)
            check("Arithmetic works", client.get("/calc", query_string={"expr": "(2+3)*4"}).data == b"20")
            for value in ("__import__('os').getcwd()", "(1).__class__", "2**1000000", "1/0", "True", "999999999999*999999999999"):
                check("Unsafe expression rejected: " + value, client.get("/calc", query_string={"expr": value}).status_code == 400)
            check("Debug endpoint removed", client.get("/debug").status_code == 404)
            check("Backup GET cannot change state", client.get("/backup").status_code == 405)
            check("Backup requires the header token", client.post("/backup").status_code == 403)
            headers = {"X-Lab-Token": token}
            check("Backup path injection rejected", client.post("/backup", query_string={"target": "../other.db"}, headers=headers).status_code == 400)
            backup = client.post("/backup", headers=headers)
            target = folder / "data/backups/backup.sqlite3"
            with sqlite3.connect(target) as connection:
                records = connection.execute("SELECT count(*) FROM users").fetchone()[0]
            check("Authenticated SQLite backup contains the demo data", backup.status_code == 200 and records == 2)
            with patch.dict(os.environ, {"LAB07_BACKUP_TOKEN": ""}):
                check("Backup disabled when token is not configured", client.post("/backup", headers=headers).status_code == 503)
            response = client.get("/")
            check("Response security headers", response.headers.get("X-Content-Type-Options") == "nosniff" and
                  "frame-ancestors 'none'" in response.headers.get("Content-Security-Policy", ""))
            check("Excessive query rejected", client.get("/search", query_string={"q": "x" * 17000}).status_code == 413)
    failed = sum(not item["passed"] for item in results)
    print(json.dumps({"checks": len(results), "passed": len(results) - failed, "failed": failed,
                      "runtime": {name: importlib.metadata.version(name) for name in ("Flask", "Werkzeug", "PyYAML")},
                      "note": "Flask test client; isolated database; ping command is mocked, real ICMP must be checked in Docker",
                      "results": results}, ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
