import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pg_expiry as t

NOW = datetime(2026, 6, 15, 12, tzinfo=timezone.utc)
# Set PG_BIN to test another PostgreSQL version.
PG_BIN = os.environ.get("PG_BIN") or os.path.dirname(shutil.which("initdb") or "")


def role(hours, **changes):
    until = (NOW + timedelta(hours=hours)).timestamp()
    return dict(role="r", until=until, login=True, rds_iam=False, sessions=0, owned=0) | changes


def run_main(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = t.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Status(unittest.TestCase):
    def status(self, *args, **changes):
        return t.classify("db", [role(*args, **changes)], NOW, 14)[0]["status"]

    def test_by_date(self):
        for hours, want in ((-1, "EXPIRED"), (0, "EXPIRED"), (1, "SOON"), (14 * 24, "SOON"),
                            (15 * 24, "ACTIVE")):
            self.assertEqual(self.status(hours), want, hours)

    def test_date_passed_but_access_may_remain(self):
        self.assertEqual(self.status(-1, sessions=2), "OVERDUE")
        self.assertEqual(self.status(-1, rds_iam=True), "OVERDUE")
        self.assertEqual(self.status(-1, rds_iam=True, login=False), "EXPIRED")
        self.assertEqual(self.status(1, sessions=2), "SOON")


class Cli(unittest.TestCase):
    def test_password_on_the_command_line_is_refused_and_not_shown(self):
        for conninfo in ("host=x password=hunter2", "host=x sslpassword=hunter2",
                         "postgresql://u:hunter2@x/db"):
            with mock.patch.object(subprocess, "run") as run:
                code, out, err = run_main("--db", "prod", conninfo)
            run.assert_not_called()
            self.assertEqual(code, 2)
            self.assertNotIn("hunter2", out + err)
        self.assertFalse(t.has_password("postgresql://u@x:5432/db"))
        self.assertFalse(t.has_password("host=x port=5432 user=u"))

    def test_one_failure_keeps_the_rest_and_exits_2(self):
        def fetch(conninfo):
            if conninfo == "bad":
                raise t.ToolError("connection refused")
            return [role(-1)]
        with mock.patch.object(t, "fetch", fetch):
            code, out, err = run_main("--db", "a", "ok", "--db", "b", "bad", "--check")
        self.assertEqual(code, 2)
        self.assertIn("EXPIRED", out)
        self.assertIn("NOT SCANNED  b: connection refused", err)


@unittest.skipUnless(PG_BIN, "PostgreSQL server binaries not found")
class RealServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        locale = mock.patch.dict(os.environ, LC_ALL="C")
        locale.start()
        cls.addClassCleanup(locale.stop)
        cls.dir = tempfile.mkdtemp(prefix="pgx")
        cls.addClassCleanup(shutil.rmtree, cls.dir)
        data = os.path.join(cls.dir, "d")
        run = dict(check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([f"{PG_BIN}/initdb", "-D", data, "-U", "postgres", "-A", "trust", "-N"], **run)
        subprocess.run([f"{PG_BIN}/pg_ctl", "-D", data, "-w", "-l", os.path.join(cls.dir, "log"),
                        "-o", f"-c listen_addresses='' -k {cls.dir}", "start"], **run)
        cls.addClassCleanup(subprocess.run, [f"{PG_BIN}/pg_ctl", "-D", data, "-m", "immediate",
                                             "stop"], **run)
        cls.conn = f"host={cls.dir} dbname=postgres user=postgres"
        cls.sql("""
            CREATE ROLE forever LOGIN; CREATE ROLE inf LOGIN VALID UNTIL 'infinity';
            CREATE ROLE old LOGIN VALID UNTIL '2001-01-01 03:00+00';
            CREATE ROLE "Odd|Name" LOGIN VALID UNTIL '-infinity';
            CREATE ROLE far LOGIN VALID UNTIL '200000-01-01';
            CREATE ROLE grp VALID UNTIL '2001-01-01';
            CREATE ROLE owner LOGIN VALID UNTIL '2001-01-01';
            CREATE TABLE owned_table (); ALTER TABLE owned_table OWNER TO owner;
            CREATE ROLE rds_iam; CREATE ROLE iam LOGIN VALID UNTIL '2001-01-01' IN ROLE rds_iam;
            CREATE ROLE busy LOGIN; CREATE ROLE reader LOGIN;""")

    @classmethod
    def sql(cls, text):
        return subprocess.run(["psql", "-X", "-At", "-v", "ON_ERROR_STOP=1", "-d", cls.conn,
                               "-c", text], check=True, capture_output=True, text=True).stdout.strip()

    def as_user(self, user):
        return self.conn.replace("user=postgres", f"user={user}")

    def scan(self, conn=None):
        code, out, err = run_main("--db", "test", conn or self.conn, "--json")
        self.assertEqual((code, err), (0, ""))
        return {r["role"]: r for r in json.loads(out)}

    def test_roles(self):
        found = self.scan()
        self.assertEqual({k: v["status"] for k, v in found.items() if k != "busy"},
                         {"old": "EXPIRED", "Odd|Name": "EXPIRED", "far": "ACTIVE", "grp": "EXPIRED",
                          "owner": "EXPIRED", "iam": "OVERDUE"})
        self.assertEqual(found["old"]["end"], "2001-01-01T03:00:00+00:00")
        self.assertEqual(found["owner"]["notes"], ["owns 1 object(s)"])
        self.assertEqual(found["grp"]["notes"], ["cannot log in"])

    def test_open_session_outlives_the_date(self):
        session = subprocess.Popen(["psql", "-X", "-At", "-d", self.as_user("busy")], text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            session.stdin.write("SELECT 1;\n")
            session.stdin.flush()
            self.assertEqual(session.stdout.readline(), "1\n")
            self.sql("ALTER ROLE busy VALID UNTIL '2001-01-01'")
            for user in ("postgres", "reader"):
                found = self.scan(self.as_user(user))["busy"]
                self.assertEqual((found["status"], found["sessions"]), ("OVERDUE", 1), user)
        finally:
            session.communicate("SELECT 2;\n")
        time.sleep(0.5)
        self.assertEqual(self.scan()["busy"]["status"], "EXPIRED")

    def test_an_ordinary_role_sees_the_same(self):
        reader = self.as_user("reader")
        self.assertEqual({k: v["notes"] for k, v in self.scan(reader).items() if k != "busy"},
                         {k: v["notes"] for k, v in self.scan().items() if k != "busy"})

    def test_query_cannot_write(self):
        with mock.patch.object(t, "QUERY", t.QUERY.replace("COMMIT;", "DROP ROLE old; COMMIT;")):
            code, _, err = run_main("--db", "test", self.conn)
        self.assertEqual(code, 2)
        self.assertIn("read-only transaction", err)
        self.assertIn("old", self.scan())

    def test_connection_error(self):
        code, _, err = run_main("--db", "gone", self.conn + " port=1")
        self.assertEqual(code, 2)
        self.assertIn("NOT SCANNED  gone:", err)


if __name__ == "__main__":
    unittest.main()
