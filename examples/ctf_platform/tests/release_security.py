"""Verify an emitted FlagForge release using an isolated SQLite database and loopback HTTP."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import unittest


def verify_event_transfer(request, admin, db, check):
    protected_file = "/api/uploads/challenge-files/artifacts/fixture.txt"
    check.assertIn(request(protected_file)[0], (401, 403))
    check.assertIn(request("/api/event-imports")[0], (401, 403))
    player = {"email": "player@example.test", "password": secrets.token_hex(24)}
    check.assertIn(request("/api/auth/register", "POST", player)[0], (200, 201))
    status, headers, reply = request("/api/auth/login", "POST", player)
    check.assertEqual(status, 200)
    player_auth = {
        "Cookie": "; ".join(cookie.split(";", 1)[0] for cookie in headers.get_all("Set-Cookie")),
        "x-csrf-token": json.loads(reply)["csrf_token"],
    }
    check.assertIn(request(protected_file, headers=player_auth)[0], (401, 403))

    status, headers, content = request(protected_file, headers=admin)
    check.assertEqual((status, content), (200, b"fixture"))
    check.assertIn("attachment", headers["Content-Disposition"])
    check.assertIn("no-store", headers["Cache-Control"])

    binary = bytes([0, 0xFF, 0x80, 0x0A])

    def upload():
        boundary = secrets.token_hex(16)
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="fixture.bin"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode() + binary + f"\r\n--{boundary}--\r\n".encode()
        headers = {**admin, "Content-Type": f"multipart/form-data; boundary={boundary}"}
        status, _, reply = request("/api/uploads/challenge-files", "POST", body, headers)
        check.assertEqual(status, 201)
        return json.loads(reply)["object_key"]

    stored = upload()
    unused = upload()
    upload_path = "/api/uploads/challenge-files/" + unused
    no_csrf = {name: value for name, value in admin.items() if name != "x-csrf-token"}
    check.assertIn(request(upload_path, "DELETE", headers=no_csrf)[0], (401, 403))
    check.assertTrue((Path(db.execute("PRAGMA database_list").fetchone()[2]).parent / "var/uploads" / unused).is_file())
    check.assertEqual(request(upload_path, "DELETE", headers=admin)[0], 204)

    file_entry = {
        "file_name": "fixture.bin", "content_type": "application/octet-stream", "description": "Fixture archive",
        "download_url": "/challenge-files/" + stored, "object_key": stored,
        "sha256": hashlib.sha256(binary).hexdigest(), "size_bytes": len(binary),
    }
    bundle = {
        "event": {
            "slug": "fixture", "title": "Imported event", "summary": "Fixture summary",
            "description": "Fixture description", "starts_at": "2030-01-01T00:00:00Z",
            "ends_at": "2030-01-02T00:00:00Z", "max_team_size": 4, "status": "live",
        },
        "announcements": [{"title": "Fixture notice", "body": "Fixture event notice.", "pinned": True}],
        "challenges": [{
            "slug": "fixture", "title": "Imported task", "category": "misc", "difficulty": "easy",
            "status": "published", "points": 100, "prompt": "Fixture prompt.", "author_handle": "fixture",
            "secret": {"flag_value": "FLAG{fixture_example}", "solution_notes": "Fixture solution."},
            "hints": [{"title": "Hint", "body": "Fixture hint.", "sort_order": 1}],
            "files": [file_entry, {
                "file_name": "Fixture link", "download_url": "https://example.test/fixture.txt",
                "size_bytes": 0,
            }],
        }],
    }
    key = secrets.token_hex(16)
    payload = {"import_key": key, "payload": bundle}
    path = "/api/event-imports"
    check.assertIn(request(path, "POST", payload, player_auth)[0], (401, 403))
    check.assertIn(request(path, "POST", payload, no_csrf)[0], (401, 403))
    status, _, reply = request(path, "POST", payload, admin)
    check.assertEqual(status, 201, reply)
    status, _, reply = request(f"{path}?filter_import_key={key}", headers=admin)
    check.assertEqual(status, 200)
    [receipt] = json.loads(reply)["items"]
    check.assertEqual(set(receipt), {"id", "event_id", "import_key"})
    event_id = receipt["event_id"]
    check.assertEqual(db.execute("SELECT status FROM ctf_event WHERE id=?", (event_id,)).fetchone(), ("draft",))
    check.assertEqual(db.execute("SELECT payload FROM ctf_event_import WHERE id=?", (receipt["id"],)).fetchone(), ("{}",))
    check.assertEqual(request(f"/api/events/{event_id}")[0], 404)
    check.assertEqual(request(file_entry["download_url"])[0], 404)
    check.assertEqual(request("/api/uploads/challenge-files/" + stored, headers=admin)[2], binary)
    check.assertEqual(request("/api/uploads/challenge-files/" + stored, "DELETE", headers=admin)[0], 409)

    before = db.execute("SELECT count(*) FROM ctf_event").fetchone()
    check.assertGreaterEqual(request(path, "POST", payload, admin)[0], 400)
    payload["import_key"] = secrets.token_hex(16)
    file_entry["size_bytes"] = -1
    check.assertGreaterEqual(request(path, "POST", payload, admin)[0], 400)
    check.assertEqual(db.execute("SELECT count(*) FROM ctf_event").fetchone(), before)
    check.assertIsNone(db.execute(
        "SELECT id FROM ctf_event_import WHERE import_key=?", (payload["import_key"],),
    ).fetchone())
    check.assertIn(request(f"/api/events/{event_id}/go-live", "POST", headers=admin)[0], (200, 204))
    check.assertEqual(request(file_entry["download_url"])[2], binary)


def verify(binary, bundle, native=False):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        database = root / "fixture.db"
        db = sqlite3.connect(database)
        db.execute("PRAGMA foreign_keys=ON")
        for migration in sorted((bundle / "migrations").glob("*.sql")):
            db.executescript(migration.read_text())
        shutil.copytree(bundle / "public", root / "public")
        files = root / "var/uploads/artifacts"
        files.mkdir(parents=True)
        (files / "fixture.txt").write_text("fixture")
        db.execute("""INSERT INTO ctf_event
            (description, ends_at, max_team_size, slug, starts_at, status, summary, title)
            VALUES ('event','2030-01-02T00:00:00Z',1,'fixture','2030-01-01T00:00:00Z','live','summary','Event')""")
        db.execute("""INSERT INTO ctf_challenge
            (author_handle,category,difficulty,event_id,points,prompt,slug,solve_count,status,title)
            VALUES ('author','misc','easy',1,10,'prompt','fixture',0,'draft','Fixture')""")
        db.execute("""INSERT INTO ctf_challenge_file (challenge_id, download_url, file_name, object_key, size_bytes)
            VALUES (1,'/challenge-files/artifacts/fixture.txt','fixture.txt','artifacts/fixture.txt',7)""")
        db.execute("INSERT INTO ctf_challenge_hint (body,challenge_id,sort_order,title) VALUES ('hint',1,0,'Hint')")
        db.execute("INSERT INTO ctf_team (captain_user_id,member_count,name,tag,total_solves) VALUES (1,0,'Team','TM',0)")
        db.execute("INSERT INTO ctf_team_member (handle,role,team_id,user_id) VALUES ('Captain','captain',1,1)")
        db.execute("INSERT INTO ctf_event_registration (event_id,registered_by_user_id,team_id) VALUES (1,1,1)")
        check = unittest.TestCase()
        with check.assertRaisesRegex(sqlite3.IntegrityError, "roster is full"):
            db.execute("INSERT INTO ctf_team_member (handle,role,team_id,user_id) VALUES ('Player','member',1,2)")
        db.commit()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(PATH=os.defpath, DATABASE_URL=f"sqlite:{database}", JWT_SECRET=secrets.token_hex(48),
                   BIND_ADDR=f"127.0.0.1:{port}", VSR_HTTP_WORKERS="1", RUST_LOG="warn")
        command = [str(binary)]
        if native:
            (root / "api.eon").write_bytes((bundle / "api.eon").read_bytes())
            command += ["serve", str(root / "api.eon"), "--bind-addr", env["BIND_ADDR"]]
        else:
            shutil.copy2(binary, root / "flagforge-ctf")
            command = [str(root / "flagforge-ctf")]
        (root / "public/release-fixture.txt").write_text("installed asset")
        process = subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.DEVNULL)

        def request(path, method="GET", body=None, headers=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                options = {"x-vsr-anon-key": "vsr-default-anon-client-key", **(headers or {})}
                if path in ("/api/auth/password-reset", "/api/auth/password-reset?vsr-script"):
                    options.pop("x-vsr-anon-key")  # Ordinary document and script navigation.
                if body is not None and not isinstance(body, bytes):
                    options["Content-Type"] = "application/json"
                    body = json.dumps(body)
                conn.request(method, path, body=body, headers=options)
                response = conn.getresponse()
                return response.status, response.headers, response.read()
            finally:
                conn.close()

        def check_public(visible):
            for name in ("challenges", "challenge-hints", "challenge-files"):
                status, _, page = request(f"/api/{name}")
                check.assertEqual(status, 200, (name, page))
                check.assertEqual(json.loads(page)["total"], int(visible), name)
                status, _, count = request(f"/api/{name}/count")
                check.assertEqual(status, 200, (name, count))
                check.assertEqual(json.loads(count)["count"], int(visible), name)
                check.assertEqual(request(f"/api/{name}/1")[0], 200 if visible else 404, name)
            status, headers, body = request("/challenge-files/artifacts/fixture.txt")
            check.assertEqual(status, 200 if visible else 404)
            if visible:
                check.assertEqual(body, b"fixture")
                check.assertIn("attachment", headers["Content-Disposition"])
                check.assertEqual(headers["X-Content-Type-Options"], "nosniff")
                check.assertIn("no-store", headers["Cache-Control"])

        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"release exited with {process.returncode}")
                try:
                    if request("/readyz")[0] == 200:
                        break
                except OSError:
                    time.sleep(0.1)
            check_public(False)
            check.assertEqual(request("/release-fixture.txt")[2], b"installed asset")
            check.assertIn(request("/api/starter-packs/1")[0], (401, 403))
            status, _, reply = request("/api/auth/verify-email", "POST", {"token": "expired-fixture-token"})
            check.assertEqual(status, 400)
            check.assertEqual(json.loads(reply)["code"], "invalid_token")
            account = {"email": "organizer@example.test", "password": secrets.token_hex(24)}
            check.assertIn(request("/api/auth/register", "POST", account)[0], (200, 201))
            db.execute("UPDATE user SET role='admin' WHERE email=?", (account["email"],))
            db.commit()
            status, headers, body = request("/api/auth/login", "POST", account)
            check.assertEqual(status, 200)
            auth = json.loads(body)
            check.assertEqual(set(auth), {"csrf_token"})
            check.assertIn("no-store", headers["Cache-Control"])
            cookies = headers.get_all("Set-Cookie")
            check.assertTrue(any("HttpOnly" in c and c.startswith("__Host-flagforge_session=") for c in cookies))
            for cookie in cookies:
                check.assertIn("Secure", cookie)
                check.assertIn("SameSite=Strict", cookie)
                check.assertIn("Path=/", cookie)
            auth_headers = {"Cookie": "; ".join(c.split(";", 1)[0] for c in cookies)}
            status, headers, _ = request("/api/challenges/1", headers=auth_headers)
            check.assertEqual(status, 200)
            check.assertIn("no-store", headers["Cache-Control"])
            check.assertEqual(request("/api/starter-packs/1", headers=auth_headers)[0], 200)
            check.assertEqual(request("/api/auth/account", headers=auth_headers)[0], 200)
            db.execute("UPDATE ctf_challenge SET status='published' WHERE id=1")
            db.commit()
            check_public(True)
            db.execute("UPDATE ctf_event SET status='draft' WHERE id=1")
            db.commit()
            check_public(False)
            check.assertEqual(request("/api/events/1")[0], 404)
            check.assertEqual(request("/api/events/1", headers=auth_headers)[0], 200)
            for path in ("/account", "/account/admin", "/api/auth/password-reset"):
                status, _, html = request(path, headers=auth_headers)
                check.assertEqual(status, 200, path)
                check.assertIn(b'src="?vsr-script"', html)
                status, headers, script = request(path + "?vsr-script", headers=auth_headers)
                check.assertEqual(status, 200, path)
                check.assertIn("javascript", headers["Content-Type"])
                check.assertIn(b"/api/auth", script)
            for path, title in (
                ("/account", "FlagForge-tili"),
                ("/account/admin", "FlagForgen käyttäjähallinta"),
                ("/api/auth/password-reset", "Salasanan palautus"),
            ):
                preferences = {
                    "Accept-Language": "en-GB",
                    "Cookie": auth_headers["Cookie"] + "; vsr_ui_lang=fi",
                }
                status, headers, html = request(path, headers=preferences)
                check.assertEqual(status, 200, path)
                check.assertEqual(headers["Content-Language"], "fi")
                check.assertIn("no-store", headers["Cache-Control"])
                check.assertIn(b'<html lang="fi">', html)
                check.assertIn(f"<title>{title}</title>".encode(), html)
                status, headers, script = request(path + "?vsr-script", headers=preferences)
                check.assertEqual(status, 200, path)
                check.assertEqual(headers["Content-Language"], "fi")
                check.assertIn(b'const pageLanguage = "fi";', script)
            path = "/api/auth/verify-email"
            for languages, expected in (("sv;q=1, fi-FI;q=0.8, en;q=0.5", "fi"), ("fi;q=0, en;q=0.8", "en")):
                status, headers, html = request(path, headers={"Accept-Language": languages})
                check.assertEqual(status, 200)
                check.assertEqual(headers["Content-Language"], expected)
                check.assertIn(f'<html lang="{expected}">'.encode(), html)
            status, _, html = request(path + "?token=invalid-fixture-token", headers={"Accept-Language": "fi"})
            check.assertEqual(status, 200)
            check.assertIn("Vahvistuslinkki on virheellinen.".encode(), html)
            status, _, reply = request("/api/auth/logout", "POST", headers=auth_headers)
            check.assertEqual(status, 403)
            check.assertEqual(json.loads(reply)["code"], "invalid_csrf")
            auth_headers["x-csrf-token"] = auth["csrf_token"]
            verify_event_transfer(request, auth_headers, db, check)
            check.assertIn(request("/api/auth/logout", "POST", headers=auth_headers)[0], (200, 204))
            recovery = "/api/auth/password-reset/request"
            for _ in range(5):
                check.assertIn(request(recovery, "POST", {"email": "absent@example.test"})[0], (202, 503))
            status, headers, _ = request(recovery, "POST", {"email": "absent@example.test"})
            check.assertEqual(status, 429)
            check.assertGreater(int(headers["Retry-After"]), 0)
        finally:
            process.terminate()
            process.wait(timeout=15)
            db.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--native", action="store_true", help="Run the same checks through vsr serve")
    args = parser.parse_args()
    verify(args.binary.resolve(), args.bundle.resolve(), args.native)
    print("Release security checks passed")
