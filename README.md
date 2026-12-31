# pg-expiry

Lists PostgreSQL roles that have an expiry date (`VALID UNTIL`): what expired and was never dropped, what is about to end, and what expired but is still connected.

PostgreSQL only checks `VALID UNTIL` when someone logs in with a password. It doesn't close sessions that are already open, and it doesn't drop the role.

It is read-only: it runs one query per server inside a read-only transaction. It has no dependencies besides `psql`.

```
$ pg-expiry --utc --db orders-prod "service=orders" --db billing-prod "service=billing"
STATUS   ENDS                       DATABASE      ROLE            NOTES
OVERDUE  2026-12-28 03:00  3d ago   orders-prod   ana_rw          2 open session(s)
EXPIRED  2026-12-20 03:00  11d ago  billing-prod  migration_2026  owns 3 object(s)
SOON     2027-01-05 03:00  in 5d    orders-prod   vendor_ro

1 overdue, 1 expired, 1 soon, 0 active
```

## Usage

Requires Python 3.10+ and `psql`.

```bash
python3 pg_expiry.py                                      # uses PGHOST, PGUSER, PGPASSWORD...
python3 pg_expiry.py --db NAME "host=... dbname=... user=... sslmode=require"
python3 pg_expiry.py --db a "service=a" --db b "service=b" --days 30
python3 pg_expiry.py --check                              # exit 1 if anything needs attention
python3 pg_expiry.py --json
```

`NAME` is only the label shown in the table. Roles belong to the whole server, so scan one database per server.

To get a `pg-expiry` command:

```bash
uv tool install git+https://github.com/FranciscoZanonDP/pg-expiry
```

Passwords are not accepted in `--db`, because other users of the machine could see them. Use `PGPASSWORD`, a [password file](https://www.postgresql.org/docs/current/libpq-pgpass.html) or a [service file](https://www.postgresql.org/docs/current/libpq-pgservice.html). The tool never prompts for one.

If a server can't be read, it is reported as `NOT SCANNED`, the rest are still shown, and the exit code is 2.

## Statuses

| Status | Meaning |
| --- | --- |
| `OVERDUE` | The date passed, but the role has open sessions or can use RDS IAM authentication. **It may still have access.** |
| `EXPIRED` | The date passed and neither of those applies. The role can be cleaned up. |
| `SOON` | Ends within `--days` (14 by default). |
| `ACTIVE` | Ends later than that. |

The notes also say if a role owns objects, which blocks `DROP ROLE` until they are reassigned, or if it can't log in.

## Limits

- `VALID UNTIL` limits password logins only. A role that signs in another way (certificate, Kerberos, `trust`) can show as `EXPIRED` and still get in. RDS IAM is the only other method it looks for.
- Roles with no expiry date are not listed.
- Other roles can still use the permissions of an expired role they belong to.

## Tests

```bash
python3 -m unittest discover -s tests
```

They start a temporary local PostgreSQL server, or skip that part if `initdb` isn't installed. Set `PG_BIN` to choose another version.

## Related

[iam-expiry](https://github.com/FranciscoZanonDP/iam-expiry) does the same for AWS IAM access.

## License

[MIT](LICENSE)
