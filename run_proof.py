"""Run HTTP and S3 acceptance with an isolated local PostgreSQL cluster."""

from getpass import getuser
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from sqlalchemy import URL


def main():
    pg_bin = Path(os.environ["PG_BIN"]).resolve()
    with TemporaryDirectory(prefix="cal-run-proof-", dir="/tmp") as directory:
        sandbox = Path(directory)
        data = sandbox / "data"

        def pg(tool, *args):
            subprocess.run([str(pg_bin / tool), *map(str, args)], check=True, timeout=30)

        pg("postgres", "--version")
        pg("initdb", "-D", data, "-A", "trust", "-E", "UTF8", "--no-locale", "--no-sync")
        pg("pg_ctl", "-D", data, "-l", sandbox / "postgres.log", "-w", "-s", "-o",
           f"-c listen_addresses='' -c unix_socket_directories={sandbox} -c unix_socket_permissions=0700", "start")
        try:
            url = URL.create("postgresql+psycopg", getuser(), database="postgres", query={"host": directory})
            return subprocess.run(
                [sys.executable, "-m", "pytest", "-v", "-s", "-p", "no:cacheprovider", *sys.argv[1:]],
                cwd=Path(__file__).resolve().parent,
                env={**os.environ, "PROOF_DATABASE_URL": str(url), "PYTHONDONTWRITEBYTECODE": "1"}, check=False,
            ).returncode
        finally:
            pg("pg_ctl", "-D", data, "-m", "fast", "-w", "-s", "stop")


if __name__ == "__main__":
    raise SystemExit(main())
