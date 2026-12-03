"""Process-level fault injection for the CH scenarios.

Each tool acts on a real process or container and exposes the moment its fault took effect as an event, so the
scenarios wait for explicit conditions instead of sleeping or retrying:

- FaultProxy: a TCP relay that refuses, black-holes, resets or cuts connections; for PostgreSQL it holds a COMMIT or its
  reply for the transaction that ran a chosen sqlc query (crash points without product hooks), and for TLS clients it
  truncates or stalls the K-th application record (a cut in the middle of an upload, a peer that stops answering).
- TlsTerminator: TLS 1.3 in front of a plain test service for clients that only speak HTTPS.
- wait_for_socket: inotify wait for another UID's Unix socket listener.
- PostgresContainer: stop, kill and restart the testkit PostgreSQL container and wait for its readiness log line.
- ApiProcess: start, SIGKILL and restart the shipped API with the same environment.
- Netem: tc netem delay and loss inside a container's network namespace from a pinned sidecar image.
- DisposableNetwork: a labeled Docker network that exists only for one scenario.
- FakeClock: ages stored instants through the fixture; the product has no injectable clock.
- Cleanup: scenario teardown in which a failing step never replaces the failure that ended the scenario.
"""

import contextlib
import ctypes
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import threading
import time

from process import check

GATE_LABEL = "codename.example/ir0-gate"
RUN_LABEL = "codename.example/test-run"
REPO = Path(__file__).resolve().parents[2]
SQLC_NAME = re.compile(rb"--\s*name:\s*(\w+)")
COMMIT = re.compile(rb"\s*(commit|end)\b", re.IGNORECASE)
READY_LINE = b"database system is ready to accept connections"
APPLICATION_DATA = 0x17
SOCKET_EVENTS = 0x004 | 0x080 | 0x100  # inotify IN_ATTRIB | IN_MOVED_TO | IN_CREATE


def docker(*args, timeout=120):
    result = subprocess.run(["docker", *args], capture_output=True, timeout=timeout, check=False)
    check(result.returncode == 0, f"docker {args[0]} 실패: {result.stderr.decode(errors='replace')[:300]}")
    return result.stdout.decode().strip()


class Cleanup(contextlib.ExitStack):
    """Scenario teardown: every deferred step runs, last deferred first, even after one of them fails.

    The failure that ended a scenario stays its reported failure. A step that fails after it is written to stderr
    instead of replacing it, and the run's cleanup check still finds whatever that step left behind. Without an earlier
    failure, the first failing step is raised.
    """

    def defer(self, step, *args):
        def run(kind, error, trace):
            try:
                step(*args)
            except Exception as failed:  # any failure: the one already propagating must survive it
                if error is None:
                    raise
                print(f"정리 단계 {step.__qualname__} 실패 (원래 실패 유지): {failed}", file=sys.stderr, flush=True)
            return False
        self.push(run)


def pinned_image(key):
    """Image references come from tools/versions.lock so every pull is digest-pinned."""
    for line in (REPO / "tools" / "versions.lock").read_text().splitlines():
        fields = line.split("|")
        if len(fields) >= 4 and fields[0] == "image" and fields[1] == key:
            return f"{fields[2]}@{fields[3]}"
    raise RuntimeError(f"versions.lock에 {key} 이미지 고정이 없음")


def reset(sock):
    """Close with RST so the peer sees an abortive failure, not an orderly end of stream.

    close() alone does not end a TCP connection while another thread is blocked in recv on it: the in-flight call
    keeps the socket alive, so the peer would never learn of the cut. shutdown(SHUT_RD) wakes that reader without
    sending anything, and the zero-linger close that follows sends the RST.
    """
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.shutdown(socket.SHUT_RD)
    except OSError:
        pass
    sock.close()


def listening(path):
    """cpipc binds and listens, then sets mode 0660: that mode is the listener's ready signal."""
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError:
        return False
    return stat.S_ISSOCK(mode) and stat.S_IMODE(mode) == 0o660


def wait_for_socket(path, timeout):
    """Block until another process's Unix socket listener is ready, woken by inotify on its directory."""
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_CLOEXEC)
    check(fd >= 0, f"inotify 초기화 실패 (errno {ctypes.get_errno()})")
    try:
        check(libc.inotify_add_watch(fd, os.fsencode(path.parent), SOCKET_EVENTS) >= 0,
              f"inotify 감시 실패 (errno {ctypes.get_errno()})")
        deadline = time.monotonic() + timeout
        while not listening(path):
            remaining = deadline - time.monotonic()
            check(remaining > 0, f"{path.name} 소켓이 {timeout}초 안에 준비되지 않음")
            if select.select([fd], [], [], remaining)[0]:
                os.read(fd, 65536)
    finally:
        os.close(fd)


def receive(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


class Rule:
    """One-shot PostgreSQL crash point keyed by the sqlc query name a transaction executed.

    cut: reset the connection right after relaying the query, inside the transaction.
    hold-commit: keep the transaction's COMMIT at the proxy; PostgreSQL never receives it.
    hold-reply: relay the COMMIT and keep PostgreSQL's answer; the commit happened but the client never learns it.
    """

    ACTIONS = ("cut", "hold-commit", "hold-reply")

    def __init__(self, query, action):
        check(action in self.ACTIONS, f"알 수 없는 장애 동작 {action}")
        self.query, self.action = query.encode(), action
        self.fired = threading.Event()
        self.released = threading.Event()
        self.dropped = False


class Link:
    def __init__(self, client, upstream):
        self.client, self.upstream = client, upstream
        self.statements = {}
        self.armed = False
        self.hold_reply = False
        self.closed = threading.Event()

    def close(self, abortive=True):
        if self.closed.is_set():
            return
        self.closed.set()
        for sock in (self.client, self.upstream):
            if abortive:
                reset(sock)
            else:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()


class RecordRule:
    """One-shot fault inside the K-th TLS application_data record a client sends on one connection.

    Under TLS 1.3 record 1 is the client Finished and record 2 carries the first request bytes.
    truncate: relay the record header and half its payload, then reset both sides (a cut in the middle of an upload).
    stall: keep the record and everything after it until released, then reset (a peer that stops answering).
    """

    ACTIONS = ("truncate", "stall")

    def __init__(self, record, action):
        check(action in self.ACTIONS, f"알 수 없는 레코드 장애 동작 {action}")
        self.record, self.action = record, action
        self.fired = threading.Event()
        self.released = threading.Event()
        self.link = None


class FaultProxy:
    """A TCP relay in front of one upstream. Faults apply to new or live connections on request.

    Connection modes for new connections: None relays, "refuse" resets right after accept, "blackhole" accepts and
    never answers. Rules act inside a live connection: PostgreSQL rules by sqlc query name (postgres=True), TLS record
    rules by record position (records=True).
    """

    MODES = (None, "refuse", "blackhole")

    def __init__(self, upstream, *, postgres=False, records=False, host="127.0.0.1"):
        self.upstream = upstream
        self.postgres, self.records = postgres, records
        self.listener = socket.create_server((host, 0))
        self.address = f"{host}:{self.listener.getsockname()[1]}"
        self.lock = threading.Lock()
        self.links = set()
        self.held = []
        self.mode = None
        self.rule = None
        self.accepted = 0
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def retarget(self, upstream):
        with self.lock:
            self.upstream = upstream

    def fault(self, mode):
        """Set the mode for new connections; leaving blackhole resets the connections it held."""
        check(mode in self.MODES, f"알 수 없는 연결 장애 {mode}")
        with self.lock:
            self.mode = mode
            held, self.held = (self.held, []) if mode != "blackhole" else ([], self.held)
        for sock in held:
            reset(sock)

    def cut(self):
        """Reset every live connection; returns how many were cut."""
        with self.lock:
            links = list(self.links)
        for link in links:
            link.close()
        return len(links)

    def arm(self, query, action):
        check(self.postgres, "PostgreSQL 장애 지점은 PostgreSQL 프록시에서만 설정")
        return self.arm_rule(Rule(query, action))

    def arm_record(self, record, action):
        check(self.records, "TLS 레코드 장애 지점은 레코드 프록시에서만 설정")
        return self.arm_rule(RecordRule(record, action))

    def arm_rule(self, rule):
        with self.lock:
            check(self.rule is None or self.rule.fired.is_set(), "이전 장애 지점이 아직 발동하지 않음")
            self.rule = rule
            return rule

    def release(self):
        """Let a held COMMIT, reply or record continue (record stalls end with a reset)."""
        self.rule.released.set()

    def drop(self):
        """Discard what a rule holds and reset its connection."""
        rule = self.rule
        rule.dropped = True
        rule.released.set()
        if getattr(rule, "link", None) is not None:
            rule.link.close()

    def close(self):
        try:
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.listener.close()
        self.fault(None)
        self.cut()

    def serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            with self.lock:
                self.accepted += 1
                mode, upstream = self.mode, self.upstream
                if mode == "blackhole":
                    self.held.append(client)
                    continue
            if mode == "refuse":
                reset(client)
                continue
            threading.Thread(target=self.open, args=(client, upstream), daemon=True).start()

    def wrap(self, client):
        """Hook for relays that terminate a protocol on the client side; a plain relay passes the socket through."""
        return client

    def open(self, client, upstream):
        if upstream is None:
            reset(client)
            return
        host, _, port = upstream.rpartition(":")
        try:
            client = self.wrap(client)
            server = socket.create_connection((host, int(port)), timeout=5)
            server.settimeout(None)
        except OSError:
            reset(client)
            return
        link = Link(client, server)
        with self.lock:
            self.links.add(link)
        forward = self.frontend if self.postgres else self.tls_records if self.records else self.raw
        threading.Thread(target=self.pump, args=(link, forward, client, server), daemon=True).start()
        self.pump(link, self.backend, server, client)

    def pump(self, link, relay, source, target):
        try:
            relay(link, source, target)
        except (OSError, EOFError):
            pass
        finally:
            link.close(abortive=False)
            with self.lock:
                self.links.discard(link)

    @staticmethod
    def raw(link, source, target):
        while data := source.recv(65536):
            target.sendall(data)
        raise EOFError

    def backend(self, link, source, target):
        while data := source.recv(65536):
            if link.hold_reply:
                rule = self.rule
                rule.fired.set()
                rule.released.wait()
                if rule.dropped:
                    raise EOFError
                link.hold_reply = False
            target.sendall(data)
        raise EOFError

    def tls_records(self, link, source, target):
        """Relay a TLS client's records one by one so a rule can act inside the K-th application_data record."""
        seen = 0
        while True:
            header = receive(source, 5)
            body = receive(source, struct.unpack("!H", header[3:5])[0])
            if header[0] == APPLICATION_DATA:
                seen += 1
                with self.lock:
                    rule = self.rule
                    hit = rule is not None and rule.link is None and seen == rule.record
                    if hit:
                        rule.link = link
                if hit:
                    if rule.action == "truncate":
                        target.sendall(header + body[:len(body) // 2])
                    rule.fired.set()
                    if rule.action == "stall":
                        rule.released.wait()
                    link.close()
                    raise EOFError
            target.sendall(header + body)

    def frontend(self, link, source, target):
        """Relay PostgreSQL frontend messages one by one and apply the armed rule."""
        length = struct.unpack("!I", receive(source, 4))[0]
        startup = receive(source, length - 4)
        target.sendall(struct.pack("!I", length) + startup)
        while True:
            kind = receive(source, 1)
            size = struct.unpack("!I", receive(source, 4))[0]
            body = receive(source, size - 4)
            message = kind + struct.pack("!I", size) + body
            query = self.query_name(link, kind, body)
            rule = self.rule
            active = rule is not None and not rule.fired.is_set()
            if active and query == rule.query:
                if rule.action == "cut":
                    target.sendall(message)
                    rule.link = link
                    rule.fired.set()
                    link.close()
                    raise EOFError
                link.armed = True
            if active and link.armed and kind == b"Q" and COMMIT.match(body):
                rule.link = link
                if rule.action == "hold-commit":
                    rule.fired.set()
                    rule.released.wait()
                    if rule.dropped:
                        raise EOFError
                else:
                    link.hold_reply = True
                link.armed = False
            target.sendall(message)

    @staticmethod
    def query_name(link, kind, body):
        """Return the sqlc query name a Parse, Bind or simple Query message runs, tracking named statements."""
        if kind == b"P":
            name, _, rest = body.partition(b"\0")
            found = SQLC_NAME.search(rest.partition(b"\0")[0])
            link.statements[name] = found.group(1) if found else None
            return None
        if kind == b"B":
            statement = body.partition(b"\0")[2].partition(b"\0")[0]
            return link.statements.get(statement)
        if kind == b"Q":
            found = SQLC_NAME.search(body)
            return found.group(1) if found else None
        return None


class TlsTerminator(FaultProxy):
    """A TLS 1.3 server in front of a plain upstream, so a client that requires HTTPS reaches a plain test service."""

    def __init__(self, upstream, certificate, key, *, host="127.0.0.1"):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(certificate, key)
        super().__init__(upstream, host=host)

    def wrap(self, client):
        # The handshake runs on the connection's own thread; the bound only ends a client that never finishes it.
        client.settimeout(10)
        tls = self.context.wrap_socket(client, server_side=True)
        tls.settimeout(None)
        return tls


class PostgresContainer:
    """The fixture's testkit PostgreSQL container, located by this run's gate label and its loopback port."""

    def __init__(self, gate, address):
        found = [container for container in docker("ps", "-q", "--filter", f"label={GATE_LABEL}={gate}").split()
                 if address in (line.split(" -> ")[-1] for line in docker("port", container).splitlines())]
        check(len(found) == 1, f"PostgreSQL 컨테이너를 찾지 못함 ({address}, {len(found)}개)")
        self.id, self.address = found[0], address

    def stop(self, *, kill=False):
        docker("kill", self.id) if kill else docker("stop", "--time", "30", self.id)
        check(docker("inspect", "--format", "{{.State.Running}}", self.id) == "false", "PostgreSQL 컨테이너가 멈추지 않음")

    def start(self, timeout=120):
        """Start the stopped container and return the new loopback address once PostgreSQL logs readiness."""
        since = time.time()
        docker("start", self.id)
        follower = subprocess.Popen(["docker", "logs", "--follow", "--since", f"{since - 1:.3f}", self.id],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        ready = threading.Event()

        def watch():
            for line in follower.stdout:
                if READY_LINE in line:
                    ready.set()
                    return

        threading.Thread(target=watch, daemon=True).start()
        try:
            check(ready.wait(timeout), "재시작한 PostgreSQL이 준비 로그를 남기지 않음")
        finally:
            follower.kill()
            follower.wait(timeout=10)
        binding = docker("port", self.id, "5432/tcp").splitlines()[0]
        check(binding.startswith("127.0.0.1:"), f"PostgreSQL 포트 바인딩 {binding}")
        self.address = binding
        return binding


class ApiProcess:
    """The shipped API process with a fixed environment that can be killed and started again."""

    def __init__(self, binary, env, log_path, scanner, drain, started):
        self.binary, self.env, self.log_path, self.scanner = binary, env, log_path, scanner
        self.drain, self.started = drain, started
        self.child, self.logs, self.generation = None, None, 0

    def sockets(self):
        return [self.env[name] for name in ("CODENAME_BOOTSTRAP_SOCKET", "CODENAME_GITHUB_INTAKE_SOCKET") if self.env.get(name)]

    def start(self, timeout=60):
        for path in self.sockets():
            # A SIGKILL leaves the listener's socket file behind; only a socket we configured is removed.
            if os.path.lexists(path) and stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)
        self.generation += 1
        self.child = subprocess.Popen([self.binary, "--role", "api"], env=self.env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.logs = self.drain(self.child.stderr, self.started)
        check(self.logs.event.wait(timeout) and self.child.poll() is None, "API 프로세스가 시작 단계에 도달하지 못함")

    def save(self, suffix):
        text = self.logs.text()
        Path(f"{self.log_path}.{self.generation}{suffix}").write_bytes(text)
        self.scanner.clean(text, "API 로그")
        return text

    def kill(self):
        self.child.send_signal(signal.SIGKILL)
        code = self.child.wait(timeout=30)
        self.save(".killed")
        self.child = None
        check(code == -signal.SIGKILL, f"API SIGKILL 종료 코드 {code}")

    def abort(self, timeout=95):
        """Stop a process a failed scenario left running and keep its log as evidence, without judging the exit."""
        if self.child is None:
            return
        child, self.child = self.child, None
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=10)
        self.save(".aborted")

    def stop(self, timeout=95):
        if self.child is None:
            return
        child, self.child = self.child, None
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=10)
            raise
        text = self.save(".log")
        check(code == 0 and b'"phase":"stopped"' in text, f"API 정상 종료 실패 (종료 코드 {code})")


class Netem:
    """tc netem in a target container's network namespace, applied by a short-lived pinned sidecar."""

    def __init__(self, container, gate):
        self.container, self.gate = container, gate
        self.image = pinned_image("netshoot")

    def tc(self, *args):
        name = "cn-r6c-netem-" + secrets.token_hex(6)
        return docker("run", "--rm", "--name", name, "--label", f"{GATE_LABEL}={self.gate}", "--label", f"{RUN_LABEL}={name}",
                      "--network", f"container:{self.container}", "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
                      "--security-opt", "no-new-privileges", self.image, "tc", *args, timeout=300)

    def delay(self, milliseconds):
        self.tc("qdisc", "replace", "dev", "eth0", "root", "netem", "delay", f"{milliseconds}ms")
        check(f"delay {milliseconds}ms" in self.show(), "netem 지연이 적용되지 않음")

    def loss(self):
        self.tc("qdisc", "replace", "dev", "eth0", "root", "netem", "loss", "100%")
        check("loss 100%" in self.show(), "netem 손실이 적용되지 않음")

    def clear(self):
        self.tc("qdisc", "del", "dev", "eth0", "root")
        check("netem" not in self.show(), "netem 규칙이 남음")

    def show(self):
        return self.tc("qdisc", "show", "dev", "eth0")


class DisposableNetwork:
    """A Docker network labeled for this run and removed with the scenario."""

    def __init__(self, gate, *, subnet=None, gateway=None, internal=False):
        self.name = "cn-r6c-net-" + secrets.token_hex(6)
        args = ["network", "create", "--label", f"{GATE_LABEL}={gate}", "--label", f"{RUN_LABEL}={self.name}"]
        if subnet:
            args += ["--subnet", subnet]
        if gateway:
            args += ["--gateway", gateway]
        if internal:
            args.append("--internal")
        docker(*args, self.name)

    def remove(self):
        docker("network", "rm", self.name)


class FakeClock:
    """Age stored instants of one row by a step; the product compares them with its own wall clock.

    This is what a forward jump of the CP clock looks like to stored rows. It stands in for clock control only where
    the instant is not sealed: a change plan's expiry is part of its review digest, so moving it reads as tampering.
    """

    def __init__(self, fixture):
        self.fixture = fixture
        self.moves = []

    def advance(self, table, row, seconds):
        reply = self.fixture.ask("advance", table=table, id=row, seconds=seconds)
        self.moves.append({"table": table, "seconds": seconds, "columns": reply["columns"]})
        return reply
