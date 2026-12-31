#!/usr/bin/env python3
"""List PostgreSQL roles with an expiry date (VALID UNTIL). Read-only: it never changes anything."""
import argparse
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

# OVERDUE: the date passed but the role may still have access.
ORDER = {"OVERDUE": 0, "EXPIRED": 1, "SOON": 2, "ACTIVE": 3}

# VALID UNTIL accepts dates that Python can't represent, so they are clamped.
QUERY = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '20s';
SELECT coalesce(pg_catalog.json_agg(t), '[]') FROM (
  SELECT r.rolname AS role,
         extract(epoch FROM greatest('1970-01-01 00:00+00',
           least(r.rolvaliduntil, '9999-12-30 00:00+00'))) AS until,
         r.rolcanlogin AS login,
         coalesce(NOT r.rolsuper AND pg_catalog.pg_has_role(
           r.oid, pg_catalog.to_regrole('rds_iam')::oid, 'MEMBER'), false) AS rds_iam,
         (SELECT count(*) FROM pg_catalog.pg_stat_activity a WHERE a.usesysid = r.oid) AS sessions,
         (SELECT count(*) FROM pg_catalog.pg_shdepend d
           WHERE d.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass
             AND d.refobjid = r.oid AND d.deptype = 'o') AS owned
    FROM pg_catalog.pg_roles r
   WHERE r.rolvaliduntil IS NOT NULL AND r.rolvaliduntil <> 'infinity'
) t;
COMMIT;
"""


class ToolError(Exception):
    pass


def has_password(conninfo):
    return bool(re.search(r"\b(ssl)?password\s*=|://[^/@]*:[^/@]*@", conninfo, re.I))


def fetch(conninfo=None, password=None):
    """Return the roles of one server. With no conninfo, psql uses the PG* variables."""
    command = ["psql", "-X", "-q", "-A", "-t", "-w", "-v", "ON_ERROR_STOP=1", "-f", "-"]
    if conninfo:
        command += ["-d", conninfo]
    env = {"PGCONNECT_TIMEOUT": "10", **os.environ}
    if password is not None:
        env["PGPASSWORD"] = password
    try:
        result = subprocess.run(command, input=QUERY, capture_output=True, text=True,
                                timeout=60, env=env)
    except FileNotFoundError:
        raise ToolError("psql is not installed") from None
    except subprocess.TimeoutExpired:
        raise ToolError("no answer after 60 seconds") from None
    if result.returncode:
        raise ToolError(" ".join(result.stderr.split()) or "psql failed")
    try:
        return json.loads(result.stdout)
    except ValueError:
        raise ToolError("unexpected answer from psql") from None


def classify(database, roles, now, days):
    rows = []
    for role in roles:
        end = datetime.fromtimestamp(float(role["until"]), timezone.utc)
        notes = []
        if role["sessions"]:
            notes.append(f"{role['sessions']} open session(s)")
        if role["rds_iam"]:
            notes.append("can use RDS IAM auth, which may ignore the date")
        if role["owned"]:
            notes.append(f"owns {role['owned']} object(s)")
        if not role["login"]:
            notes.append("cannot log in")
        if end > now:
            status = "SOON" if end <= now + timedelta(days=days) else "ACTIVE"
        elif role["sessions"] or (role["rds_iam"] and role["login"]):
            status = "OVERDUE"
        else:
            status = "EXPIRED"
        rows.append(dict(status=status, end=end, database=database, role=role["role"],
                         sessions=role["sessions"], owned=role["owned"], notes=notes))
    return rows


def sort(rows):
    return sorted(rows, key=lambda r: (ORDER[r["status"]], r["end"], r["database"], r["role"]))


def scan(targets, now, days):
    """Return (rows, errors). One server failing does not hide the others."""
    def one(target):
        name, conninfo = target
        try:
            return classify(name, fetch(conninfo), now, days), None
        except ToolError as error:
            return [], f"{name}: {error}"

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, targets))
    rows = [row for found, _ in results for row in found]
    return sort(rows), [error for _, error in results if error]


def relative(end, now):
    seconds = abs((end - now).total_seconds())
    if seconds >= 86400:
        text = f"{int(seconds // 86400)}d"
    elif seconds >= 3600:
        text = f"{int(seconds // 3600)}h"
    else:
        text = f"{int(seconds // 60)}m"
    return f"{text} ago" if end <= now else f"in {text}"


def render(rows, now, utc=False):
    zone = timezone.utc if utc else None
    table = [("STATUS", "ENDS", "", "DATABASE", "ROLE", "NOTES")]
    for r in rows:
        table.append((r["status"], r["end"].astimezone(zone).strftime("%Y-%m-%d %H:%M"),
                      relative(r["end"], now), r["database"], r["role"], "; ".join(r["notes"])))
    widths = [max(len(line[i]) for line in table) for i in range(5)]
    lines = ["  ".join([c.ljust(w) for c, w in zip(line, widths)] + [line[5]]).rstrip()
             for line in table]
    counts = [f"{sum(r['status'] == s for r in rows)} {s.lower()}" for s in ORDER]
    return "\n".join(lines + ["", ", ".join(counts)])


def main(argv=None):
    parser = argparse.ArgumentParser(prog="pg-expiry", description=__doc__)
    parser.add_argument("--db", nargs=2, action="append", default=[], metavar=("NAME", "CONNINFO"),
                        help="a server to scan, as a libpq connection string or URL (repeatable). "
                             "Without it, the PG* environment variables are used")
    parser.add_argument("--days", type=int, default=14, help="what counts as SOON (default: 14)")
    parser.add_argument("--utc", action="store_true", help="show times in UTC, not local time")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if anything is overdue, expired or ending soon")
    args = parser.parse_args(argv)
    for name, conninfo in args.db:
        if has_password(conninfo):
            print(f"pg-expiry: {name}: don't put the password in the command, other users of this "
                  "machine can see it. Use PGPASSWORD or a password file", file=sys.stderr)
            return 2
    now = datetime.now(timezone.utc)
    targets = args.db or [(os.environ.get("PGSERVICE") or os.environ.get("PGHOST") or "local", None)]
    rows, errors = scan(targets, now, args.days)
    if args.json:
        print(json.dumps([{**r, "end": r["end"].isoformat()} for r in rows], indent=2))
    elif rows:
        print(render(rows, now, args.utc))
    elif not errors:
        print("No roles with an expiry date found.")
    for error in errors:
        print(f"NOT SCANNED  {error}", file=sys.stderr)
    if errors:
        return 2
    return int(args.check and any(r["status"] != "ACTIVE" for r in rows))


if __name__ == "__main__":
    sys.exit(main())
