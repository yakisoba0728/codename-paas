"""QA4 그래프·린트 픽스처를 임시 Go 모듈에서 검증한다."""

from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


REPO = Path(__file__).resolve().parents[2]
MODULE = "github.com/codename-dev/codename"
GRAPH = {
    "cmd/codename-server": ("internal/cp/bootstrap",),
    "cmd/codename-agent": ("internal/agent/bootstrap",),
    "cmd/codename": ("internal/client/bootstrap",),
    "internal/cp/bootstrap": ("internal/cp/gateway",),
    "internal/client/bootstrap": ("internal/client/cli",),
    "internal/domain/operations": ("internal/domain/plans",),
    "internal/domain/plans": ("internal/domain/plans/digest", "internal/domain/policy"),
    "internal/domain/plans/digest": (),
    "internal/domain/policy": (),
    "internal/cp/signer": ("internal/cp/signer/keys", "internal/workcodec"),
    "internal/cp/signer/keys": (),
    "internal/cp/gateway": ("internal/transport/agentwire",),
    "internal/transport/agentwire": ("internal/workcodec", "internal/gen/agent/v1"),
    "internal/workcodec": ("internal/gen/agent/v1",),
    "internal/gen/agent/v1": (),
    "internal/runtimeplan/docker": ("internal/ports/runtime",),
    "internal/runtimeplan/kubernetes": ("internal/ports/runtime",),
    "internal/ports/runtime": (),
    "internal/ports": ("internal/ports/runtime",),
    "internal/agent/bootstrap": ("internal/runtimeplan/docker", "internal/agent/executor"),
    "internal/agent/executor": ("internal/ports/runtime", "internal/workcodec"),
    "internal/testkit": ("internal/ports",),
    "internal/gen/openapi/server": (),
    "internal/client/cli": (),
    "internal/client/mcp": (),
    "internal/gen/sql": (),
    "test/contract/mcp": ("internal/client/cli", "internal/client/mcp"),
    "test/integration/agent": ("internal/cp/gateway", "internal/agent/executor", "internal/gen/sql"),
    "test/integration/pki": ("internal/cp/signer",),
}
ARCH = [sys.argv[1], "check", "--arch-file", ".go-arch-lint.yml"]
LINT = [sys.argv[2], "run", "--issues-exit-code=31", "--config", ".golangci.yml", "--max-same-issues=0", "--max-issues-per-linter=0", "--uniq-by-line=false"]


def run(root, command, expected=()):
    child = subprocess.run(command, cwd=root, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    code = (31 if command[0] == LINT[0] else 1) if expected else 0
    fits = child.returncode == code and all(re.search(msg, child.stdout) for msg in expected)
    if not fits:
        raise SystemExit(f"{root.name} {command}: {child.returncode}\n{child.stdout}")
    print(f"{root.name} {command[0]}: {'예상 위반 검출' if expected else '통과'}", flush=True)
    if expected:
        print(child.stdout, end="")


def module(root):
    root.mkdir()
    (root / "go.mod").write_text(f"module {MODULE}\n\ngo 1.27\n")
    for config in (".go-arch-lint.yml", ".golangci.yml"):
        shutil.copyfile(REPO / config, root / config)


def package(root, name, imports, filename="fixture.go"):
    folder = root / name
    folder.mkdir(parents=True, exist_ok=True)
    package_name = 'main' if name.startswith('cmd/') else name.rsplit('/', 1)[-1]
    lines = [f'package {package_name}']
    if imports:
        lines += ["", "import ("]
        lines.extend(f'\t_ "{MODULE}/{dep}"' for dep in imports)
        lines += [")"]
    (folder / filename).write_text("\n".join(lines) + "\n")


def arch_case(root, extra=None, expected=()):
    module(root)
    graph = dict(GRAPH)
    if extra:
        for name, imports in extra.items():
            graph[name] = (*graph.get(name, ()), *imports)
    for name, imports in graph.items():
        package(root, name, imports)
    package(root, "internal/domain/plans", ("internal/testkit",), "fixture_test.go")
    run(root, ARCH, expected)


def lint_case(root, sources, expected=(), only=None, dependency=None, tags=None):
    module(root)
    if dependency:
        run(root, ["go", "get", dependency])
    for name, source in sources.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source)
    run(root, ["gofmt", "-w", *sources])
    command = LINT + (["--enable-only", only] if only else [])
    if tags:
        command += ["--build-tags", tags]
    run(root, command, expected)


def main(root):
    arch_case(root / "정상_그래프")
    arch_case(root / "서버_에이전트", {"cmd/codename-server": ("internal/agent/bootstrap",)}, (r"cmd-server", r"internal/agent/bootstrap"))
    arch_case(root / "에이전트_CP", {"cmd/codename-agent": ("internal/cp/bootstrap",)}, (r"cmd-agent", r"internal/cp/bootstrap"))
    arch_case(root / "CLI_CP", {"cmd/codename": ("internal/cp/bootstrap",)}, (r"cmd-cli", r"internal/cp/bootstrap"))

    transitive = root / "바이너리_전이_의존"
    module(transitive)
    graph = {
        **GRAPH,
        "cmd/codename-agent": ("internal/agent/bootstrap", "internal/platform/work"),
        "internal/platform/work": ("internal/ports",),
    }
    for name, imports in graph.items():
        package(transitive, name, imports)
    run(transitive, [sys.executable, "-I", str(REPO / "tools/quality/binary-deps.py")],
        (r"codename-agent: .*internal/ports\b",))
    arch_case(root / "도메인_역방향", {"internal/domain/policy": ("internal/domain/plans/digest",)}, (r"domain-policy", r"internal/domain/plans/digest"))
    arch_case(root / "노드_CP_포트", {"internal/agent/bootstrap": ("internal/ports",)}, (r"agent-wiring", r"ports"))
    arch_case(root / "도메인_REST", {"internal/domain/plans": ("internal/gen/openapi/server",)}, (r"domain-plans", r"internal/gen/openapi/server"))
    arch_case(root / "계획기_교차", {"internal/runtimeplan/docker": ("internal/runtimeplan/kubernetes",)}, (r"docker-planner", r"internal/runtimeplan/kubernetes"))
    arch_case(root / "미등록_패키지", {"internal/platform/unmapped": ()}, (r"unmapped", r"not attached"))
    package_source = "internal/adapters/cloudflare/fixture.go"
    lint_case(root / "정상_린트", {package_source: "package cloudflare\nfunc Known() string { return \"fixture\" }\n"})
    def cognitive_score(branches):
        body = "if b { n++ }\n" * branches
        return f"package cloudflare\nfunc Score(b bool) int {{\nn := 0\n{body}return n\n}}\n"

    lint_case(root / "인지_복잡도_20", {package_source: cognitive_score(20)}, only="gocognit")
    lint_case(root / "인지_복잡도_21", {package_source: cognitive_score(21)}, (r"complexity 21.*\(gocognit\)",), only="gocognit")
    repeated = "n = n/2 + 3*n + 5\n" * 16
    duplicate = lambda name: f"func {name}(n int) int {{\n{repeated}return n\n}}\n"
    lint_case(root / "중복_코드", {package_source: "package cloudflare\n" + duplicate("First") + duplicate("Second")},
              (r"duplicate of.*\(dupl\)",), only="dupl")
    command = 'package execargv\nimport "os/exec"\nfunc Command(v string) error { return exec.Command("sh", "-c", v).Run() }\n'
    variable_url = 'package egress\nimport "net/http"\nfunc Fetch(url string) error { resp, err := http.Get(url); if err != nil { return err }; return resp.Body.Close() }\n'
    variable_path = 'package safeinput\nimport "os"\nfunc Read(path string) ([]byte,error) { return os.ReadFile(path) }\n'
    skipped_tls = 'package egress\nimport "crypto/tls"\nfunc Transport() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n'
    direct = 'package cloudflare\nimport "net/http"\nfunc Status() int { return http.StatusOK }\n'
    dialers = """package cloudflare
import ("context"; "net"; "crypto/tls")
func Plain(address string) (net.Conn, error) { return net.Dial("tcp", address) }
func PlainContext(ctx context.Context, address string) (net.Conn, error) {
    var plainDialer net.Dialer
    return plainDialer.DialContext(ctx, "tcp", address)
}
func Secure(address string) (*tls.Conn, error) {
    return tls.Dial("tcp", address, &tls.Config{MinVersion: tls.VersionTLS13})
}
func SecureContext(ctx context.Context, address string) (net.Conn, error) {
    secureDialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13}}
    return secureDialer.DialContext(ctx, "tcp", address)
}
"""
    process = """package docker
import ("os"; "syscall")
func Spawn(path string, args []string) (*os.Process, error) {
    return os.StartProcess(path, args, &os.ProcAttr{})
}
func Replace(path string, args []string) error { return syscall.Exec(path, args, nil) }
func Fork(path string, args []string) (int, error) { return syscall.ForkExec(path, args, nil) }
func Start(path string, args []string) (int, uintptr, error) { return syscall.StartProcess(path, args, nil) }
"""
    testkit = {
        "internal/domain/plans/fixture.go": f'package plans\nimport "{MODULE}/internal/testkit"\nfunc Example() string {{ return testkit.Value() }}\n',
        "internal/testkit/fixture.go": 'package testkit\nfunc Value() string { return "fixture" }\n',
    }
    lint_case(root / "argv_검사", {"internal/platform/execargv/fixture.go": command}, (r"exec.Command.*\(forbidigo\)", r"G204.*\(gosec\)"))
    lint_case(root / "변수_URL", {"internal/transport/egress/fixture.go": variable_url}, (r"G107.*\(gosec\)",), only="gosec")
    lint_case(root / "경로_TLS", {
        "internal/platform/validate/fixture.go": variable_path,
        "internal/transport/egress/fixture.go": skipped_tls,
    }, (r"G304.*\(gosec\)", r"G402.*\(gosec\)"), only="gosec")
    lint_case(root / "직접_HTTP", {package_source: direct}, (r"net/http.*\(depguard\)",))
    lint_case(root / "다른_직접_송신", {
        package_source: 'package cloudflare\nimport (_ "net/smtp"; _ "net/rpc/jsonrpc"; _ "golang.org/x/net/proxy")\n',
    }, (r"net/smtp.*\(depguard\)", r"net/rpc/jsonrpc.*\(depguard\)", r"golang.org/x/net/proxy.*\(depguard\)"),
        dependency="golang.org/x/net@v0.63.0")
    lint_case(root / "직접_연결", {package_source: dialers}, (
        r"net\.Dial'?.*\(forbidigo\)", r"tls\.Dial'?.*\(forbidigo\)",
        r"plainDialer\.DialContext.*\(forbidigo\)", r"secureDialer\.DialContext.*\(forbidigo\)",
    ))
    typed_dialer = """package cloudflare
import ("context"; "net"; "net/netip")
type embedded struct { net.Dialer }
func Connect(ctx context.Context, dialer *net.Dialer, address netip.AddrPort) (net.Conn, error) {
    return dialer.DialTCP(ctx, "tcp", netip.AddrPort{}, address)
}
var Packet = net.ListenMulticastUDP
"""
    lint_case(root / "연결_타입_메서드", {package_source: typed_dialer},
              (r"net\.Dialer.*\(forbidigo\)", r"dialer\.DialTCP.*\(forbidigo\)",
               r"net\.ListenMulticastUDP.*\(forbidigo\)"), only="forbidigo")
    packet_listener = """package cloudflare
import ("context"; "net")
type packetListener interface {
    ListenPacket(context.Context, string, string) (net.PacketConn, error)
}
func Open(ctx context.Context, listener packetListener) (net.PacketConn, error) {
    return listener.ListenPacket(ctx, "udp", "127.0.0.1:0")
}
"""
    lint_case(root / "패킷_리스너_인터페이스", {package_source: packet_listener},
              (r"listener\.ListenPacket.*\(forbidigo\)",), only="forbidigo")
    approved_dialers = """package egress
import ("context"; "net"; "crypto/tls")
func Connect(ctx context.Context, address string) (net.Conn, error) {
    dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13}}
    return dialer.DialContext(ctx, "tcp", address)
}
"""
    lint_case(root / "허가_전송", {"internal/transport/egress/fixture.go": approved_dialers})
    management_dialer = """package management
import ("context"; "net"; "net/http"; "time")
func Transport(socket string) *http.Transport {
    return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
        return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
    }}
}
"""
    arch_case(root / "관리_전송_패키지_직접_의존",
              {"internal/adapters/cloudflare": ("internal/transport/egress/management",),
               "internal/transport/egress/management": ()},
              (r"cloudflare", r"internal/transport/egress/management"))
    lint_case(root / "허가_관리_전송", {"internal/client/rest/client.go": management_dialer})
    lint_case(root / "관리_전송_경계", {"internal/client/bootstrap/fixture.go": management_dialer},
              (r"net/http.*\(depguard\)", r"net\.Dialer.*\(forbidigo\)", r"DialContext.*\(forbidigo\)"))
    lint_case(root / "관리_전송_경계_다른_파일", {"internal/client/rest/request.go": management_dialer},
              (r"net\.Dialer.*\(forbidigo\)", r"DialContext.*\(forbidigo\)"))
    tagged_call = """//go:build integration

package cloudflare

import "syscall"

var RawSocket = syscall.Socket
"""
    lint_case(root / "통합_태그_시스템_경계", {
        package_source: "package cloudflare\n",
        "internal/adapters/cloudflare/integration.go": tagged_call,
    }, (r"syscall.*\(depguard\)", r"syscall\.Socket.*\(forbidigo\)"), only="depguard,forbidigo", tags="integration")
    system_import = 'package testkit\nimport _ "syscall"\n'
    lint_case(root / "시스템_경계_정확한_경로", {"internal/testkit/live.go": system_import}, only="depguard")
    lint_case(root / "시스템_경계_중첩_경로", {"internal/nested/internal/testkit/live.go": system_import},
              (r"syscall.*\(depguard\)",), only="depguard")
    lint_case(root / "직접_프로세스", {"internal/adapters/docker/fixture.go": process}, (
        r"os\.StartProcess.*\(forbidigo\)", r"syscall\.Exec.*\(forbidigo\)",
        r"syscall\.ForkExec.*\(forbidigo\)", r"syscall\.StartProcess.*\(forbidigo\)",
    ))
    launch = """package execargv
import ("context"; "os/exec")
type ApprovedExecutable struct{ path string }
func Launch(ctx context.Context, executable ApprovedExecutable, args []string) error {
    command := exec.CommandContext(ctx, executable.path, args...)
    return command.Run()
}
"""
    launcher = "internal/platform/execargv/run.go"
    literal_shell = 'package execargv\nimport ("context"; "os/exec")\nfunc Launch(ctx context.Context) error { return exec.CommandContext(ctx, "sh", "-c", "true").Run() }\n'
    lint_case(root / "리터럴_셸_호출", {launcher: literal_shell}, (r"exec.CommandContext.*\(forbidigo\)",))
    marker = " // #nosec G204 -- 검증한 실행 파일과 고정 argv를 전달한다."
    annotated = launch.replace("args...)\n", "args...)"+marker+"\n")
    lint_case(root / "승인된_실행_호출", {launcher: annotated})
    lint_case(root / "미표시_실행_호출", {launcher: launch}, (r"G204.*\(gosec\)",))
    gate = [sys.executable, "-I", str(REPO / "tools/quality/check-suppressions.py"), "."]
    run(root / "승인된_실행_호출", gate)
    added = root / "승인된_실행_호출" / "internal/platform/execargv/other.go"
    for source in (annotated, launch.replace("package execargv", "/* #nosec G204 -- 시험 */\npackage execargv"),
                   launch.replace("package execargv", "//gosec:disable G204 -- 시험\npackage execargv")):
        added.write_text(source)
        run(root / "승인된_실행_호출", gate, (r"other\.go:.*보안 린트 예외 위반",))
    generated = "// Code generated by fixture. DO NOT EDIT.\npackage fixture\n"
    source_gate = root / "린트_제외_소스"
    generated_file = source_gate / "internal/gen/fixture.go"
    generated_file.parent.mkdir(parents=True)
    generated_file.write_text(generated)
    run(source_gate, gate)
    rogue = source_gate / "fixture.go"
    rogue.write_text(generated)
    run(source_gate, gate, (r"fixture\.go: 등록되지 않은 생성 코드 표식",))
    rogue.unlink()
    (source_gate / "fixture.s").touch()
    run(source_gate, gate, (r"fixture\.s: Go 어셈블리",))
    lint_case(root / "배포_대역", testkit, (r"internal/testkit.*\(depguard\)",))


if __name__ == "__main__":
    with TemporaryDirectory(prefix="codename-go-boundaries-") as directory:
        main(Path(directory))
