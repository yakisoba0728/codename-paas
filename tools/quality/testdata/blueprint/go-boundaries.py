"""구현 저장소의 Go 의존 그래프와 실제 린트 설정을 §2·§8.1과 대조한다."""

import argparse
from bisect import bisect_right
from collections import defaultdict, deque
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import yaml


HERE = Path(__file__).resolve().parent
DEFAULT_BACKEND = HERE.parents[2] / "backend"
SYSTEM_PACKAGES = ("syscall", "golang.org/x/sys/unix")
# D-019 (00-decisions.md, builder product connection of 2026-12-03): nf_tables
# announces ruleset changes over netlink, and the builder rechecks its second
# isolation layer on each one. The raw netlink socket stays in this file.
NETLINK_FILE = "internal/adapters/buildkit/netfilter_linux.go"
FILE_SCOPE = frozenset({
    "internal/adapters/backup/postgres_linux.go",
    "internal/adapters/backup/watermark_linux.go",
    # D-019 (same interpretation, disk): a new build is refused before it
    # starts when the builder host lacks the space one build may use.
    "internal/adapters/buildkit/disk_linux.go",
    NETLINK_FILE,
    "internal/adapters/docker/state.go",
    "internal/agent/secretfiles/volume.go",
    "internal/agent/spool/snapshot.go",
    "internal/client/bootstrap/ownership_unix.go",
    "internal/cp/bootstrap/signer.go",
    # §8.1: CP signing and storage credential files share the owner, link and
    # nonblocking-open checks, and rotation serializes on the key directory
    # lock. Keep the stat fixture scoped to these checks.
    "internal/cp/bootstrap/secret_keys_unix.go",
    "internal/cp/bootstrap/secret_keys_test.go",
    "internal/cp/local/recovery/checkpoint_credential.go",
    "internal/cp/local/bootstrap/socket_linux.go",
    "internal/platform/config/flags_unix.go",
    # Architecture §10.2 and blueprint §8.3 require a persistent, serialized
    # upgrade lock and protected TUF state. The lint rule pins the flock call.
    "internal/platform/update/store.go",
    "internal/platform/validate/owner_unix.go",
    "internal/transport/cpipc/socket_linux.go",
})
SOCKET_SCOPE = (
    "internal/transport/egress/",
    "internal/transport/agentwire/",
    "internal/transport/cpipc/",
    "internal/cp/local/bootstrap/socket_linux.go",
    "internal/client/rest/client.go",
    NETLINK_FILE,
)
SOCKET_TEST = "test/integration/api/unix_transport_test.go"
HTTP_SCOPE = (
    "internal/transport/egress/",
    "internal/transport/agentwire/",
    "internal/cp/rest/",
    "internal/cp/gateway/",
    "internal/client/rest/",
    # Blueprint E2E-13 workload witness. This executable only serves the
    # fixture protocol and has no outbound HTTP allowance under forbidigo.
    "test/e2e/revisionfixture/main.go",
)
EXEC_SCOPE = "internal/platform/execargv/"
EXEC_CALL = EXEC_SCOPE + "run.go"
EXEC_PROCESS = EXEC_SCOPE + "process_unix.go"
MANAGEMENT_DIALER = "internal/transport/egress/management"
INTEGRATION_TAG = "-tags=integration"
CONSTANT_SCOPE = (
    "cmd/",
    "internal/client/rest/request.go",
    "internal/testkit/live.go",
    # The workload witness is an executable and handles only the SIGTERM constant.
    "test/e2e/revisionfixture/main.go",
)
FILE_CALLS = ("Open", "Openat", "Close", "Flock", "FcntlFlock", "Mkfifo", "Mkfifoat", "Stat", "Fstat",
              "Lstat", "Statfs", "Chown", "Fchown", "Chmod", "Fchmod")
SOCKET_CALLS = ("Socket", "Socketpair", "Connect", "Bind", "Listen", "Accept", "Accept4", "Sendto", "Sendmsg",
                "Recvfrom", "Recvmsg", "GetsockoptUcred")
PROCESS_CALLS = ("Exec", "ForkExec", "StartProcess")
NETLINK_CALLS = ("SockaddrNetlink", "ParseNetlinkMessage", "Poll", "PollFd")
DIALER_SYMBOLS = (
    "net.Dialer", "tls.Dialer",
    *(f"net.(*net.Dialer).{name}" for name in ("Dial", "DialContext", "DialTCP", "DialUDP", "DialIP", "DialUnix")),
    "tls.(*tls.Dialer).Dial", "tls.(*tls.Dialer).DialContext",
)
MULTICAST_SYMBOL = "net.ListenMulticastUDP"
SYMBOLS = {
    "HTTP": ("http.DefaultClient", "http.DefaultTransport", "http.Get", "http.Post", "http.PostForm",
             "http.Head", "http.NewRequest"),
    "프로세스": ("os.StartProcess", "exec.Command", "exec.CommandContext",
              *(f"{pkg}.{name}" for pkg in ("syscall", "unix") for name in PROCESS_CALLS)),
    "연결": ("net.Dial", "net.DialTimeout", "net.DialTCP", "net.DialUnix", "net.DialUDP", "net.DialIP",
           "tls.Dial", "tls.DialWithDialer", *DIALER_SYMBOLS),
    "패킷": ("net.ListenPacket", "net.ListenIP", "net.ListenUDP", "net.ListenUnixgram",
           "net.(*net.ListenConfig).ListenPacket", MULTICAST_SYMBOL),
    "소켓": tuple(f"{pkg}.{name}" for pkg in ("syscall", "unix") for name in SOCKET_CALLS),
    "파일": tuple(f"{pkg}.{name}" for pkg in ("syscall", "unix") for name in FILE_CALLS),
}
RULE_EXCEPTIONS = {
    "HTTP": (),
    "프로세스": (EXEC_CALL,),
    "연결": (*SOCKET_SCOPE, SOCKET_TEST),
    "패킷": SOCKET_SCOPE,
    "소켓": SOCKET_SCOPE,
    "파일": FILE_SCOPE,
}


def under(path, scope):
    return any(path.startswith(entry) if entry.endswith("/") else path == entry for entry in scope)


def run(root, *args, arch_deep=False):
    env = {**os.environ, "GOWORK": "off"}
    if arch_deep:
        env["GOFLAGS"] = f"{env.get('GOFLAGS', '')} {INTEGRATION_TAG}".strip()
    return subprocess.run(args, cwd=root, env=env, text=True, capture_output=True)


def go_graph(root):
    result = run(root, "go", "list", "-mod=readonly", INTEGRATION_TAG, "-deps", "-json", "./...")
    if result.returncode:
        raise ValueError(f"go list 실패\n{result.stderr}")
    raw = result.stdout
    decoder = json.JSONDecoder()
    packages = {}
    module = None
    offset = 0
    nonspace = re.compile(r"\S")
    while match := nonspace.search(raw, offset):
        package, offset = decoder.raw_decode(raw, match.start())
        packages[package["ImportPath"]] = package
        details = package.get("Module", {})
        if details.get("Main"):
            module = details["Path"]
    if module is None:
        raise ValueError(f"{root}: 주 Go 모듈이 없습니다")
    return module, packages


def family(path, base):
    return path.removeprefix(base).split("/", 1)[0] if path.startswith(base) else ""


def forbidden_edge(src, dst):
    if src == dst:
        return None
    if under(dst, (MANAGEMENT_DIALER, MANAGEMENT_DIALER + "/")) and src != "internal/client/rest":
        return "REST 클라이언트 밖의 관리 HTTPS 연결기 참조"
    if (dst.startswith(("tools/", "test/", "internal/testkit"))
            and not src.startswith(("tools/", "test/", "internal/testkit"))):
        return "배포 코드의 시험·개발 도구 의존"
    if src.startswith("internal/domain/") and not under(dst, (
        "internal/domain/", "internal/platform/", "internal/model", "internal/model/",
        "internal/ports", "internal/ports/", "internal/runtimeplan", "internal/runtimeplan/",
    )):
        return "도메인의 어댑터·조립·전송·생성물 의존"
    if src.startswith(("internal/domain/", "internal/workcodec")) and dst.startswith("internal/platform/execargv"):
        return "도메인·공유 코덱의 프로세스 실행 의존"
    src_adapter = family(src, "internal/adapters/")
    dst_adapter = family(dst, "internal/adapters/")
    if src_adapter:
        if dst_adapter and dst_adapter != src_adapter:
            return "어댑터 내부 교차 참조"
        if dst.startswith(("internal/cp/", "internal/agent/", "internal/client/")):
            return "어댑터의 구체 조립·상위 계층 참조"
        if dst.startswith("internal/domain/") and src_adapter != "postgres":
            return "저장소 경계 밖 어댑터의 도메인 의존"
    if src.startswith("internal/cp/") and not src.startswith("internal/cp/bootstrap") and dst_adapter:
        return "CP 업무 역할의 구체 어댑터 선택"
    if (src.startswith("internal/agent/") and not src.startswith("internal/agent/bootstrap")
            and dst_adapter):
        return "노드 업무 역할의 구체 어댑터 선택"
    if src.startswith("internal/platform/") and dst.startswith("internal/") and not dst.startswith("internal/platform/"):
        return "공통 리프의 상위 계층 참조"
    if dst == "internal/gen/sql" and src_adapter != "postgres" and not src.startswith(("test/", "tools/")):
        return "PostgreSQL 밖의 생성 SQL 참조"
    if dst.startswith("internal/gen/openapi/server") and not src.startswith(("internal/cp/rest", "test/", "tools/")):
        return "REST 경계 밖의 생성 서버 참조"
    if dst.startswith("internal/gen/openapi/client") and not src.startswith(("internal/client/", "test/", "tools/")):
        return "REST 클라이언트 경계 밖의 생성 클라이언트 참조"
    if src.startswith("internal/cp/signer") and dst.startswith("internal/gen/agent/"):
        return "signer의 에이전트 생성물 직접 참조"
    if (src.startswith("internal/workcodec") and dst.startswith("internal/")
            and dst != "internal/gen/agent/v1" and not dst.startswith("internal/platform/")):
        return "공유 코덱의 Connect 서비스·제품 계층 참조"
    src_plan = family(src, "internal/runtimeplan/")
    dst_plan = family(dst, "internal/runtimeplan/")
    if src_plan and dst_plan and src_plan != dst_plan:
        return "런타임 계획기 교차 참조"
    if src.startswith("test/integration/") and dst.startswith("test/integration/"):
        if family(src, "test/integration/") != family(dst, "test/integration/") and dst != "test/integration/runtime":
            return "통합 시험 경계 교차 참조"
    return None


def inspect_graph(module, packages, errors):
    prefix = module + "/"
    local = {path.removeprefix(prefix): row for path, row in packages.items() if path.startswith(prefix)}
    storage = set()
    edges = 0
    for src, row in sorted(local.items()):
        for target in row.get("Imports", ()):
            if not target.startswith(prefix):
                if src.startswith("internal/domain/") and target in {"net/http", "database/sql", *SYSTEM_PACKAGES}:
                    errors.append(f"go list: {src} → {target}: 도메인 I/O 경계")
                continue
            dst = target.removeprefix(prefix)
            edges += 1
            if reason := forbidden_edge(src, dst):
                errors.append(f"go list: {src} → {dst}: {reason}")
            if family(src, "internal/adapters/") == "postgres" and dst.startswith("internal/domain/"):
                storage.add(family(dst, "internal/domain/"))
    for name in ("codename", "codename-agent", "codename-server"):
        start = f"cmd/{name}"
        if start not in local:
            errors.append(f"go list: 배포 진입점 누락 {start}")
            continue
        pending = deque([start])
        seen = set()
        while pending:
            path = pending.popleft()
            if path in seen:
                continue
            seen.add(path)
            adapter = family(path, "internal/adapters/")
            bad = path.startswith(("internal/testkit", "test/", "tools/"))
            if name == "codename-agent":
                bad |= path.startswith(("internal/cp/", "internal/client/", "internal/domain/", "internal/gen/sql"))
                bad |= path == "internal/ports" or adapter in {"postgres", "queue", "cloudflare", "tailscale"}
            if name == "codename-server":
                bad |= adapter in {"docker", "kubernetes", "swarm", "traefik", "buildkit"}
            if name == "codename":
                bad |= path.startswith(("internal/cp/", "internal/agent/", "internal/gen/sql")) or bool(adapter)
            if bad:
                errors.append(f"go list: {start}의 전이 경계 → {path}")
            pending.extend(dep.removeprefix(prefix) for dep in local.get(path, {}).get("Imports", ())
                           if dep.startswith(prefix))
    print(f"go list: 모듈 패키지 {len(local)}개, 직접 간선 {edges}개, PostgreSQL의 도메인 계열 {len(storage)}개")
    return local


def component_paths(spec, names):
    paths = spec["in"]
    paths = [paths] if isinstance(paths, str) else paths
    representatives = set()
    for pattern in paths:
        root = pattern.removesuffix("/**")
        representatives.add(root.replace("*", "boundary-fixture"))
        if pattern.endswith("/**"):
            representatives.add(root.replace("*", "boundary-fixture") + "/boundary-fixture")
        representatives.update(name for name in names if glob_match(name, pattern))
    return representatives


def inspect_architecture(config, names, errors):
    if config.get("allow", {}).get("depOnAnyVendor") is not False:
        errors.append("arch 설정: 외부 패키지의 지정 경계가 열려 있음")
    components = config["components"]
    vendors = config.get("vendors", {})
    paths = {key: component_paths(value, names) for key, value in components.items()}
    # arch-lint의 시험 대역 공통 등록은 depguard가 제품 import에서 차단한다.
    common = {
        key for key in config.get("commonComponents", ())
        if key not in paths or any(not path.startswith("internal/testkit") for path in paths[key])
    }
    storage = set()
    domain_graph = defaultdict(set)
    violations = set()
    for key, sources in paths.items():
        spec = config["deps"].get(key, {})
        for dep in set(spec.get("mayDependOn", ())) | common:
            if dep not in paths:
                errors.append(f"arch 설정: {key}의 미등록 컴포넌트 {dep}")
                continue
            for src in sources:
                for dst in paths[dep]:
                    if reason := forbidden_edge(src, dst):
                        violations.add((key, dep, reason))
                    src_domain = family(src, "internal/domain/")
                    dst_domain = family(dst, "internal/domain/")
                    if src_domain and dst_domain and src_domain != dst_domain:
                        domain_graph[src_domain].add(dst_domain)
                    if family(src, "internal/adapters/") == "postgres" and dst_domain:
                        storage.add(dst_domain)
        if any(src.startswith("internal/domain/") for src in sources):
            for vendor in spec.get("canUse", ()):
                vendor_paths = component_paths(vendors[vendor], ())
                if any(not under(path, ("golang.org/x/crypto", "golang.org/x/crypto/", "filippo.io/age", "filippo.io/age/"))
                       for path in vendor_paths):
                    violations.add((key, vendor, "도메인의 외부 I/O·SDK 의존 허용"))
    for key, dep, reason in sorted(violations):
        errors.append(f"arch 설정: {key} → {dep}: {reason}")
    for domain in sorted(domain_graph):
        pending = deque(domain_graph[domain])
        seen = set()
        while pending:
            current = pending.popleft()
            if current == domain:
                errors.append(f"arch 설정: 도메인 의존 순환 {domain}")
                break
            if current not in seen:
                seen.add(current)
                pending.extend(domain_graph[current])
    print(f"arch 설정: 컴포넌트 {len(components)}개, PostgreSQL의 도메인 허용 계열 {len(storage)}개")


def expand_braces(pattern):
    match = re.search(r"\{([^{}]*)\}", pattern)
    if not match:
        return [pattern]
    return [expanded for part in match[1].split(",")
            for expanded in expand_braces(pattern[:match.start()] + part + pattern[match.end():])]


def glob_match(path, pattern):
    for value in expand_braces(pattern):
        tokens = re.findall(r"\*\*/|\*\*|\*|\?|.", value)
        regex = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
        if re.fullmatch("".join(regex.get(token, re.escape(token)) for token in tokens), path):
            return True
    return False


def allowed_glob(pattern, scope, tests):
    if pattern == "$test":
        return tests
    for value in expand_braces(pattern.removeprefix("${config-path}/")):
        value = value.removeprefix("**/")
        if not any(value.startswith(entry) if entry.endswith("/") else value == entry for entry in scope):
            return False
    return True


def depguard_match(entries, pkg, standard_packages=()):
    # depguard v2는 정렬된 목록에서 패키지 이하의 마지막 항목 하나를 확인한다.
    entries = sorted({item for entry in entries for item in (standard_packages if entry == "$gostd" else (entry,))})
    index = bisect_right([entry.rstrip("$") for entry in entries], pkg) - 1
    if index < 0:
        return 0
    entry = entries[index]
    if entry.endswith("$"):
        return len(entry) if pkg == entry[:-1] else 0
    if "." in pkg and not any(char in entry for char in "./"):
        return 0
    return len(entry) if pkg.startswith(entry) else 0


def deny_import(rules, pkg, scope, tests, errors, standard_packages=()):
    candidate_found = False
    for key, rule in rules.items():
        denied = depguard_match((item["pkg"] for item in rule.get("deny", ())), pkg, standard_packages)
        allowed = depguard_match(rule.get("allow", ()), pkg, standard_packages)
        mode = rule.get("list-mode", "").lower()
        if mode == "strict":
            blocked = not allowed or allowed <= denied
        elif mode == "lax":
            blocked = denied and allowed <= denied
        elif mode in ("", "original"):
            blocked = denied or (rule.get("allow") and not allowed)
        else:
            raise ValueError(f"depguard: {key}의 알 수 없는 list-mode {mode}")
        if not blocked:
            continue
        files = rule.get("files", ())
        included = [pattern for pattern in files if not pattern.startswith("!")]
        if included and "$all" not in included:
            continue
        candidate_found = True
        for pattern in files:
            if pattern.startswith("!") and not allowed_glob(pattern[1:], scope, tests):
                errors.append(f"depguard: {pkg} 범위 밖 예외 {pattern}")
    if not candidate_found:
        errors.append(f"depguard: {pkg}의 전체 경계 import 차단 규칙 누락")


def allowed_regex(pattern, scope):
    if not pattern.startswith("^"):
        return False
    # golangci가 쓰는 경로 정규식의 고정 접두·파일명과 선택 그룹을 확인한다.
    variants = [pattern[1:]]
    while any(re.search(r"\(([^()]+\|[^()]+)\)", value) for value in variants):
        expanded = []
        for value in variants:
            match = re.search(r"\(([^()]+\|[^()]+)\)", value)
            if match:
                expanded.extend(value[:match.start()] + part + value[match.end():] for part in match[1].split("|"))
            else:
                expanded.append(value)
        variants = expanded
    return all(any(
        value.startswith(entry) and not value[len(entry):].startswith(("?", "*", "+", "{")) and not re.search(r"(?<!\\)\|", value)
        if entry.endswith("/") else value == re.escape(entry) + "$"
        for entry in scope
    ) for value in variants)


def inspect_lint(config, module, errors):
    linters = config["linters"]
    settings = linters.get("settings", {})
    required = {"depguard", "forbidigo", "gosec"}
    enabled = set(linters.get("enable", ())) - set(linters.get("disable", ()))
    if missing := required - enabled:
        errors.append(f"golangci 설정: 필수 린터 비활성 {', '.join(sorted(missing))}")
    deny = settings.get("depguard", {}).get("rules", {})
    standard_packages = ()
    if any("$gostd" in rule.get("allow", ()) or any(item["pkg"] == "$gostd" for item in rule.get("deny", ()))
           for rule in deny.values()):
        go_root = subprocess.check_output(["go", "env", "GOROOT"], text=True).strip()
        standard_packages = tuple(entry.name for entry in (Path(go_root) / "src").iterdir() if entry.is_dir())
    syscall_scope = (*CONSTANT_SCOPE, *FILE_SCOPE, *SOCKET_SCOPE, EXEC_PROCESS)
    for pkg, scope, tests in (
        ("os/exec", (EXEC_SCOPE,), False),
        ("net/http", HTTP_SCOPE, True),
        ("net/smtp", (), False),
        ("net/rpc", (), False),
        ("golang.org/x/net/proxy", (), False),
        ("database/sql", ("internal/agent/journal/sqlite.go",), False),
        (module + "/internal/testkit", (), True),
        *((pkg, syscall_scope, False) for pkg in SYSTEM_PACKAGES),
    ):
        deny_import(deny, pkg, scope, tests, errors, standard_packages)
    settings_forbid = settings.get("forbidigo", {})
    patterns = [(re.compile(rule["pattern"]), rule.get("msg", "")) for rule in settings_forbid.get("forbid", ())]
    if not settings_forbid.get("analyze-types"):
        errors.append("forbidigo: 타입 분석 설정 누락")
    if missing := {"G107", "G204", "G304", "G402"} - set(settings.get("gosec", {}).get("includes", ())):
        errors.append(f"gosec: 필수 규칙 누락 {', '.join(sorted(missing))}")
    messages = defaultdict(set)
    for category, symbols in SYMBOLS.items():
        absent = []
        for symbol in symbols:
            matched = [msg for pattern, msg in patterns if pattern.search(symbol)]
            if not matched:
                absent.append(symbol)
            messages[category].update(matched)
        if absent:
            errors.append(f"forbidigo: {category} 규칙 누락 {', '.join(absent)}")
    exclusions = linters.get("exclusions", {})
    for key in ("paths", "paths-except", "presets"):
        if exclusions.get(key):
            errors.append(f"golangci 설정: 필수 경계에 영향을 주는 공통 exclusions.{key}")
    for rule in exclusions.get("rules", ()):
        applies = set(rule.get("linters", required)) & required
        if not applies:
            continue
        path = rule.get("path", "")
        if applies & {"depguard", "gosec"}:
            errors.append(f"golangci 설정: 지정 주석 밖 depguard/gosec 예외 {path}")
        if "forbidigo" not in applies:
            continue
        text = rule.get("text", "")
        categories = [category for category, labels in messages.items() if text and
                      any(msg and re.search(text, msg) for msg in labels)]
        if not categories or any(not allowed_regex(path, RULE_EXCEPTIONS[category]) for category in categories):
            errors.append(f"forbidigo: 범주 밖 또는 범주 미지정 예외 {path} ({text})")
        if "프로세스" in categories and not ("exec" in rule.get("source", "") and "#nosec G204" in rule["source"]):
            errors.append(f"forbidigo: 승인된 execargv 한 줄을 넘는 예외 {path}")
        if path == "^" + re.escape(SOCKET_TEST) + "$" and '"unix"' not in rule.get("source", ""):
            errors.append(f"forbidigo: Unix 픽스처의 한 줄 제한 누락 {path}")
        if path == r"^internal/client/rest/client\.go$" and '"unix"' not in rule.get("source", ""):
            errors.append(f"forbidigo: 관리 REST Unix 호출의 한 줄 제한 누락 {path}")


def system_category(name):
    file_mode = re.fullmatch(r"S_I(?:[RWX](?:USR|GRP|OTH)|RWX[UGO]|SUID|SGID|SVTX)", name)
    if (name in {"Stat_t", "Statfs_t"} or name.startswith(("O_", "LOCK_", "S_IF", "F_"))
            or name in FILE_CALLS or file_mode):
        return "파일", FILE_SCOPE
    if name in {"Ucred", "Sockaddr", "SockaddrUnix"} or name.startswith(("AF_", "SOCK_", "SOL_", "SO_", "MSG_")) or name in SOCKET_CALLS:
        return "소켓", SOCKET_SCOPE
    if name in NETLINK_CALLS or name.startswith(("NETLINK_", "NFNL", "NLMSG_", "POLL")):
        return "넷링크", (NETLINK_FILE,)
    if re.fullmatch(r"(SIG|E)[A-Z0-9]+", name):
        return "상수", (*CONSTANT_SCOPE, *FILE_SCOPE, *SOCKET_SCOPE, EXEC_PROCESS)
    if name in PROCESS_CALLS:
        return "프로세스 시작", ()
    # D-010 item 2 gives each control-plane role its own UID and 12 §10.1 admits
    # only the approved UID on role IPC, so the root key rotation tool starts its
    # helper as that role. The credential is a start attribute of execargv.
    if name in {"SysProcAttr", "Kill", "Credential"}:
        return "프로세스 정리", (EXEC_PROCESS,)
    return "분류되지 않은 시스템 호출", ()


def inspect_system_uses(root, files, errors):
    with TemporaryDirectory(prefix="codename-go-uses-") as temp:
        scan = Path(temp) / "scan.go"
        scan.write_bytes((HERE / "go-system-uses.go").read_bytes())
        result = subprocess.run(["go", "run", str(scan)], cwd=temp,
                                input=json.dumps([str(file) for file in files]), text=True, capture_output=True,
                                env={**os.environ, "GOWORK": "off"})
    if result.returncode:
        raise ValueError(f"Go 시스템 호출 탐색 실패\n{result.stderr}")
    seen = defaultdict(set)
    rejected = defaultdict(set)
    for use in json.loads(result.stdout):
        path = Path(use["File"]).relative_to(root).as_posix()
        symbol = use["Symbol"]
        category, scope = system_category(symbol)
        seen[category].add(path)
        if not under(path, scope):
            rejected[(path, category)].add(symbol)
    for (path, category), symbols in sorted(rejected.items()):
        errors.append(f"시스템 호출 {category}: {path}: {', '.join(sorted(symbols))}")
    return seen


def policy_fixtures():
    for src, dst, expected in (
        ("internal/adapters/postgres", "internal/domain/newstore", False),
        ("internal/domain/newstore", "internal/adapters/postgres", True),
        ("internal/adapters/docker", "internal/adapters/kubernetes", True),
        ("internal/cp/bootstrap", "internal/adapters/postgres", False),
        ("internal/cp/signer", "internal/gen/agent/v1", True),
        ("internal/transport/agentwire", "internal/gen/agent/v1", False),
        ("test/integration/docker", "test/integration/runtime", False),
        ("test/integration/docker", "test/integration/pki", True),
        ("internal/client/rest", MANAGEMENT_DIALER, False),
        ("internal/client/mcp", MANAGEMENT_DIALER, True),
    ):
        assert bool(forbidden_edge(src, dst)) == expected, (src, dst)
    assert allowed_glob("**/internal/cp/{rest,gateway}/**", HTTP_SCOPE, True)
    assert not allowed_glob("**/internal/cp/**", HTTP_SCOPE, True)
    assert allowed_regex("^internal/transport/(egress|agentwire|cpipc)/", SOCKET_SCOPE)
    assert not allowed_regex(r"^internal/client/rest/[^/]+\.go$", SOCKET_SCOPE)
    assert not allowed_regex(r"^internal/transport/egress/|^internal/domain/", SOCKET_SCOPE)

    assert allowed_glob("${config-path}/internal/cp/{rest,gateway}/**", HTTP_SCOPE, True)
    for mode in ("original", "strict", "lax"):
        for allow, deny, pkg, blocked in (
            ("net$", "net/http$", "net/http", True),
            ("net/http$", "net", "net/http", mode == "original"),
            ("net/http$", "net", "net/http/httptest", True),
            ("net", "net/http$", "net/http/httptest", False),
            ("net$", "net/http$", "net/http/httptest", mode != "lax"),
            ("net/http", "net/http", "net/http", True),
        ):
            errors = []
            deny_import({"fixture": {"list-mode": mode, "allow": [allow], "deny": [{"pkg": deny}]}},
                        pkg, (), False, errors)
            assert (not errors) == blocked, (mode, allow, deny, pkg, errors)
    assert depguard_match(["$gostd"], "net/http", ("net",)) == 3
    assert not depguard_match(["$gostd"], "net.example/pkg", ("net",))
    for symbol in ("S_IRUSR", "S_IWUSR", "S_IXGRP", "S_IRWXO", "S_ISUID"):
        category, scope = system_category(symbol)
        assert category == "파일" and under("internal/agent/secretfiles/volume.go", scope)
        assert not under("internal/agent/secretfiles/volume_test.go", scope)

    fixture_module = "example.invalid/fixture"
    denied_packages = {
        "os/exec", "net/http", "net/smtp", "net/rpc", "golang.org/x/net/proxy",
        "database/sql", fixture_module + "/internal/testkit", *SYSTEM_PACKAGES,
    }
    rules = {pkg: {"files": ["$all"], "deny": [{"pkg": pkg + "$"}]} for pkg in denied_packages}
    config = {"linters": {"enable": ["depguard", "forbidigo", "gosec"], "settings": {
        "depguard": {"rules": rules},
        "forbidigo": {"analyze-types": True, "forbid": [
            {"pattern": "^" + re.escape(symbol) + "$", "msg": category}
            for category, symbols in SYMBOLS.items() for symbol in symbols
        ]},
        "gosec": {"includes": ["G107", "G204", "G304", "G402"]},
    }}}
    errors = []
    inspect_lint(config, fixture_module, errors)
    assert not errors, errors
    forbid = config["linters"]["settings"]["forbidigo"]
    original = forbid["forbid"]
    for symbol in (*DIALER_SYMBOLS, MULTICAST_SYMBOL):
        pattern = "^" + re.escape(symbol) + "$"
        forbid["forbid"] = [rule for rule in original if rule["pattern"] != pattern]
        diagnostics = []
        inspect_lint(config, fixture_module, diagnostics)
        category = "패킷" if symbol == MULTICAST_SYMBOL else "연결"
        assert diagnostics == [f"forbidigo: {category} 규칙 누락 {symbol}"], diagnostics
    forbid["forbid"] = original
    del rules["syscall"]
    rules["golang.org/x/sys/unix"]["files"].append("!**/internal/adapters/**")
    config["linters"]["exclusions"] = {"rules": [
        {"linters": ["forbidigo"], "path": "^internal/adapters/", "text": "^소켓$"},
    ]}
    inspect_lint(config, fixture_module, errors)
    assert len(errors) == 3, errors


def fixtures():
    policy_fixtures()
    with TemporaryDirectory(prefix="codename-go-boundary-fixtures-") as temp:
        root = Path(temp)
        examples = {
            ("internal/domain/plans/signal.go", "SIGTERM", "상수", False),
            ("cmd/codename/file.go", "Mkfifo", "파일", False),
            ("internal/client/bootstrap/ownership_unix.go", "S_IRUSR", "파일", True),
            ("internal/client/bootstrap/fixture.go", "S_IRUSR", "파일", False),
            ("internal/client/bootstrap/ownership_unix.go", "S_IRWXU", "파일", True),
            ("internal/client/bootstrap/special_mode.go", "S_ISUID", "파일", False),
            ("internal/adapters/backup/socket_linux.go", "Socket", "소켓", False),
            (NETLINK_FILE, "SockaddrNetlink", "넷링크", True),
            (NETLINK_FILE, "NFNLGRP_NFTABLES", "넷링크", True),
            ("internal/adapters/buildkit/events_linux.go", "SockaddrNetlink", "넷링크", False),
            ("internal/transport/egress/netlink.go", "NETLINK_NETFILTER", "넷링크", False),
        }
        for category, symbol, paths in (
            ("상수", "SIGTERM", CONSTANT_SCOPE),
            ("파일", "Flock", FILE_SCOPE),
            ("소켓", "Socket", SOCKET_SCOPE),
        ):
            for allowed in paths:
                sample = allowed + "fixture.go" if allowed.endswith("/") else allowed
                examples.add((sample, symbol, category, True))
                examples.add((sample, "Exec", "프로세스 시작", False))
        sources = defaultdict(list)
        for path, symbol, _, _ in sorted(examples):
            sources[path].append(f"var _ = system.{symbol}\n")
        files = []
        for path, body in sources.items():
            fixture = root / path
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_text('package fixture\nimport system "syscall"\n' + "".join(body))
            files.append(fixture)
        errors = []
        uses = inspect_system_uses(root, files, errors)
        for path, symbol, category, permitted in examples:
            assert path in uses[category], (path, uses)
            assert (f"시스템 호출 {category}: {path}: {symbol}" not in errors) == permitted, errors
    print(f"픽스처: 구조·depguard·forbidigo 판정과 시스템 호출 경로별 정상·부정 {len(examples)}건 통과")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend", type=Path, nargs="?", default=DEFAULT_BACKEND,
                        help="실제 .go-arch-lint.yml과 .golangci.yml이 있는 Go 저장소")
    parser.add_argument("--fixtures-only", action="store_true", help="경계 검사기의 픽스처만 실행")
    args = parser.parse_args()
    fixtures()
    if args.fixtures_only:
        return

    root = args.backend.resolve()
    errors = []
    try:
        architecture = yaml.safe_load((root / ".go-arch-lint.yml").read_text())
        lint = yaml.safe_load((root / ".golangci.yml").read_text())
        module, graph = go_graph(root)
        local = inspect_graph(module, graph, errors)
        inspect_architecture(architecture, local, errors)
        inspect_lint(lint, module, errors)
        files = sorted({Path(pkg["Dir"]) / filename for pkg in local.values()
                        for filename in (*pkg.get("GoFiles", ()), *pkg.get("CgoFiles", ()))
                        if pkg.get("Dir")})
        uses = inspect_system_uses(root, files, errors)
        print("실제 시스템 호출/상수 경로: " + ", ".join(f"{category} {len(paths)}개" for category, paths in sorted(uses.items())))
        for args in (
            ("go-arch-lint", "check", "--arch-file", ".go-arch-lint.yml", "--output-color=false"),
            ("golangci-lint", "config", "verify", "--config", ".golangci.yml"),
        ):
            result = run(root, *args, arch_deep=args[0] == "go-arch-lint")
            if result.returncode:
                errors.append(f"{args[0]} 검증 실패\n{result.stdout}{result.stderr}".rstrip())
            else:
                print(f"{args[0]} {' '.join(args[1:3])}: 통과")
    except (KeyError, OSError, TypeError, ValueError, yaml.YAMLError, re.error) as exc:
        errors.append(str(exc))
    for error in errors:
        print(error)
    if errors:
        raise SystemExit(f"Go 경계 위반 {len(errors)}건")
    print("Go 경계 대조 통과")


if __name__ == "__main__":
    main()
