"""Run the PostgreSQL 18.7 migration and role suite in a disposable lab."""

import argparse
from contextlib import contextmanager
import difflib
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
from urllib.parse import quote, urlencode


ROOT = Path(__file__).resolve().parents[3]
FIXTURES = Path(__file__).resolve().parent / "testdata"
ROLES = ("migrator", "api", "worker", "gateway", "signer", "recovery")
CATALOG_COUNTS = """
SELECT count(*),
       count(*) FILTER (WHERE NOT (relrowsecurity AND relforcerowsecurity)
                        OR pg_get_userbyid(relowner) <> 'codename_migrator')
FROM pg_class JOIN pg_namespace ON pg_namespace.oid = relnamespace
WHERE nspname = 'codename' AND relkind = 'r'
"""


def run(*args, stdin=None, env=None, capture=False, timeout=90):
    return subprocess.run(
        args, cwd=ROOT, check=True, text=True, input=stdin, timeout=timeout,
        env=env, stdout=subprocess.PIPE if capture else None,
    ).stdout


def image():
    for line in (ROOT / "tools/versions.lock").read_text().splitlines():
        if line.startswith("image|postgres|"):
            _, _, image_ref, digest = line.split("|")
            return f"{image_ref}@{digest}"
    raise RuntimeError("PostgreSQL 이미지 잠금 항목이 없습니다.")


@contextmanager
def laboratory(password):
    name = f"cn-r1a-postgres-{secrets.token_hex(6)}"
    label = "codename.example/test-run=" + name
    try:
        run("docker", "run", "-d", "--rm", "--name", name, "--label", label,
            "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD", image(),
            env={**os.environ, "POSTGRES_PASSWORD": password}, capture=True)
        for _ in range(80):
            ready = subprocess.run(
                ("docker", "exec", name, "pg_isready", "-q", "-h", "127.0.0.1", "-U", "postgres"),
                timeout=5, check=False,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("PostgreSQL의 TCP 준비 시간이 초과됐습니다.")
        port = run("docker", "port", name, "5432/tcp", capture=True).strip().removeprefix("127.0.0.1:")
        if not port.isdecimal():
            raise RuntimeError("PostgreSQL의 loopback 포트 매핑이 올바르지 않습니다.")
        yield name, port
    finally:
        owned = run("docker", "ps", "-aq", "--filter", "label=" + label, capture=True).split()
        if owned:
            run("docker", "rm", "-fv", *owned, capture=True)
        remaining = run("docker", "ps", "-aq", "--filter", "label=" + label, capture=True)
        if remaining.strip():
            raise RuntimeError(f"PostgreSQL 시험 리소스가 남았습니다. {name}")


def psql(name, sql, database="codename", capture=True):
    return run("docker", "exec", "-i", name, "psql", "-X", "-qAt", "-F", "|", "-v",
               "ON_ERROR_STOP=1", "-U", "postgres", "-d", database, stdin=sql, capture=capture)


def provision(name, password):
    version = psql(name, "SHOW server_version_num;", database="postgres").strip()
    if version != "180007":
        raise RuntimeError(f"PostgreSQL 18.7이 필요합니다. server_version_num={version}")
    psql(name, "CREATE DATABASE codename;", database="postgres")
    psql(name, (ROOT / "db/roles.sql").read_text())
    psql(name, "REVOKE CONNECT, TEMP ON DATABASE codename FROM PUBLIC; REVOKE CREATE ON SCHEMA public FROM PUBLIC;")
    for role in ROLES:
        psql(name, f"""
            CREATE ROLE {role}_login LOGIN NOINHERIT PASSWORD '{password}';
            GRANT codename_{role} TO {role}_login WITH INHERIT FALSE, SET TRUE;
            GRANT CONNECT ON DATABASE codename TO {role}_login;
            ALTER ROLE {role}_login IN DATABASE codename SET search_path TO pg_catalog,codename;
        """)


def dsn(role, password, port, **options):
    args = urlencode({"sslmode": "disable", "connect_timeout": "5", **options}, quote_via=quote)
    return f"postgres://{role}_login:{password}@127.0.0.1:{port}/codename?{args}"


def roundtrip(name, port, password):
    goose = run("./scripts/ci/install-tool", "goose", capture=True).strip()
    env = {
        **os.environ, "GOOSE_DRIVER": "postgres",
        "GOOSE_DBSTRING": dsn("migrator", password, port, options="-c role=codename_migrator"),
    }
    states = []
    for step in ("up", "down", "up"):
        run(goose, "-dir", "db/migrations", "-table", "codename_migrations.goose_db_version",
            "-timeout", "30s", step, env=env)
        states.append(tuple(map(int, psql(name, CATALOG_COUNTS).strip().split("|"))))
    before, removed, after = states
    if removed != (0, 0) or after != before or after[0] == 0 or after[1] != 0:
        raise RuntimeError(f"goose 왕복의 표 수 또는 RLS·소유자가 다릅니다. {states}")
    print(f"PostgreSQL 18.7 Up/Down/Up: {before[0]} → {removed[0]} → {after[0]}개 표", flush=True)


def verify_roles(name):
    psql(name, (FIXTURES / "seed.sql").read_text())
    print("D-059 실제 로그인 시험", flush=True)
    psql(name, (FIXTURES / "db-boundaries.sql").read_text(), capture=False)
    actual = psql(name, (FIXTURES / "db-registry.sql").read_text())
    expected = (FIXTURES / "db-registry.tsv").read_text()
    if actual != expected:
        sys.stderr.writelines(difflib.unified_diff(expected.splitlines(True), actual.splitlines(True),
                                                   fromfile="db-registry.tsv", tofile="PostgreSQL 18.7"))
        raise RuntimeError("DDL 권한 레지스트리가 실제 카탈로그와 다릅니다.")
    print("실제 카탈로그와 권한 레지스트리 차이 0", flush=True)


def terminated(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gate", nargs="?", choices=("ci-pr", "ci-round", "cover", "test-race"))
    gate = parser.parse_args().gate
    signal.signal(signal.SIGTERM, terminated)
    password = secrets.token_hex(24)
    with laboratory(password) as (name, port):
        provision(name, password)
        roundtrip(name, port, password)
        verify_roles(name)
        env = {
            **os.environ,
            "GOWORK": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=readonly",
            **{f"CN_TEST_PG_{role.upper()}_DSN": dsn(role, password, port) for role in ROLES if role != "migrator"},
        }
        if gate:
            run("./scripts/ci/check", gate, env=env, timeout=1800)
            return
        report = ROOT / "dist/ci" / name
        report.mkdir(parents=True)
        profile = report / "coverage.out"
        run("go", "test", "-race", "-count=1", "-v", "-covermode=atomic",
            f"-coverprofile={profile}", "./internal/adapters/postgres", env=env)
        run("python3", "-I", "tools/quality/check-coverage.py", profile)


if __name__ == "__main__":
    main()
