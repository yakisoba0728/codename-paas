"""Remove each CLI/MCP safeguard and each approval binding, and require every guarding test to fail on the
assertion that names the safeguard.

A mutant is detected only when each of its guarding tests ran under `go test -json` and failed with the
expected assertion in its output. A build failure, timeout, skipped or missing test is a harness error, never a
detection. `--report FILE` (or CN_MUTATION_REPORT) writes the verdicts with the commit they were measured on.
Exit codes: 0 every mutant detected, 1 a mutant survived or failed on another assertion, 2 harness error.
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
TEST_TIMEOUT = 600
ASSERTION = re.compile(r"^\s*[^:]+_test\.go:\d+: \[mutation assertion\] (?P<message>.*)$")
PACKAGE_SUMMARY = re.compile(r"^(PASS|FAIL|(?:ok|FAIL) *\t[^\n]+)$")

PLANS = "./internal/domain/plans"
MCP = "./internal/client/mcp"
CONTRACT_MCP = "./test/contract/mcp"
CONTRACT_CLI = "./test/contract/cli"
APPLY = "internal/domain/plans/apply.go"
APPROVAL = "internal/domain/plans/approval.go"
RESULT = "internal/client/mcp/result.go"

# (name, file, [(old, new), ...] applied in order, [(package, test, expected assertion), ...])
MUTANTS = [
    ("D-063 읽기 도구만 등록", "internal/client/mcp/catalog.go",
     [('return op.Risk == "read" && slices.ContainsFunc(', "return slices.ContainsFunc(")],
     [(MCP, "TestCatalogRegistersReadToolsOnly", "묶음에 쓰기 도구 등록"),
      (CONTRACT_MCP, "TestStdioCatalog", "도구 수 = "),
      (CONTRACT_MCP, "TestStdioWriteToolsDisabled", "쓰기 도구가 REST에 도달")]),
    ("SEC-REQ-024 모든 문자열 정제", RESULT,
     [("if !validSchema(t.output, payload) || !sanitize(payload) {", "if !validSchema(t.output, payload) {")],
     [(MCP, "TestResultSanitizesEveryString", "정제되지 않은 출력")]),
    ("SEC-REQ-024 제어 문자 키 거부", RESULT,
     [("\t\t\tif redactText(key, maxAPIResponse) != key {\n\t\t\t\treturn false\n\t\t\t}\n", "")],
     [(MCP, "TestResultSanitizesEveryString", "제어 문자를 담은 키 수락")]),
    ("SEC-REQ-024 정제 뒤 출력 스키마 재검증", RESULT,
     [("\t\tif !validSchema(t.output, payload) {\n\t\t\treturn nil, internalError()\n\t\t}\n"
       "\t\treturn &mcpsdk.CallToolResult{StructuredContent: payload}, nil",
       "\t\treturn &mcpsdk.CallToolResult{StructuredContent: payload}, nil")],
     [(MCP, "TestResultRevalidatesSanitizedOutput", "정제 뒤 출력 스키마를 어긴 결과 수락")]),
    ("SEC-REQ-024 서버 파생 scope 입력 제외", "internal/client/mcp/schema.go",
     [('return name != "scope" && (operation != "getAppLogs" || name != "follow")',
       'return operation != "getAppLogs" || name != "follow"')],
     [(CONTRACT_MCP, "TestStdioCatalog", "입력에 서버 파생·사람 전용 필드 scope"),
      (CONTRACT_MCP, "TestSecurity_PromptInjectionAndStepUp", "예상하지 않은 REST 호출: /api/v1/events")]),
    ("IR6-B-01 CLI 본문 그대로 전달", "internal/client/cli/catalog.gen.go",
     [('api.PlanAppDeleteWithBody(ctx, input.ids[0], input.ids[1], input.ids[2], input.ids[3], &params, "application/json", '
       "bytes.NewReader(input.body))",
       'api.PlanAppDelete(ctx, input.ids[0], input.ids[1], input.ids[2], input.ids[3], &params, '
       "client.PlanAppDeleteJSONRequestBody{})")],
     [(CONTRACT_CLI, "TestRequestBodyIsForwardedVerbatim", "stdin 본문이 그대로 전달되지 않음")]),
    ("R6AB-003 정제 뒤 Problem 길이 절단", RESULT,
     [("\tfor _, key := range []string{\"title\", \"detail\"} {\n"
       "\t\tif property := schema.Schema().Properties[key]; property != nil && property.MaxLength != nil {\n"
       "\t\t\tpayload[key] = clipRunes(payload[key].(string), *property.MaxLength)\n\t\t}\n\t}\n", "")],
     [(MCP, "TestProblemRevalidatesAfterSanitize", "정제 뒤 Problem 거부"),
      (CONTRACT_MCP, "TestSecurity_ProblemSanitizedWithinSchema", "JSON-RPC 오류: &{Code:-32603 Message:E-MCP-002}")]),
    ("R6AB-003 정제 뒤 Problem 스키마 재검증", RESULT,
     [("\tif !validSchema(schema, payload) {\n\t\treturn nil, internalError()\n\t}\n\tresult :=", "\tresult :=")],
     [(MCP, "TestProblemRevalidatesAfterSanitize", "정제 뒤 스키마를 벗어난 중첩 필드 수락"),
      (CONTRACT_MCP, "TestSecurity_ProblemSanitizedWithinSchema", '예상 JSON-RPC 오류 -32603 "E-MCP-002", 실제 <nil>')]),
    ("R6AB-008 비신뢰 블록의 서버 출처 보존", RESULT,
     [('node["text"], node["truncated"] = text[:end], truncated',
       'node["text"], node["truncated"], node["source"] = text[:end], truncated, "mcp"')],
     [(MCP, "TestTextBudgetKeepsSourceLabels", "→ mcp"),
      (CONTRACT_MCP, "TestSecurity_UntrustedSourceLabels", "→ mcp")]),
    ("R6AB-001 계획 생성자의 자기 승인 거부", APPROVAL,
     [("\tif !deny && plan.Subject == decider.Subject().ID() {\n\t\treturn errcode.AUTH002\n\t}\n", "")],
     [(PLANS, "TestApprovalRejectsPlanCreator", "error = <nil>, want E-AUTH-002")]),
    ("D-049 이전 사람 계획은 승인과 거절 대상에서 제외", APPROVAL,
     [("\tif metadata.SubjectKind == model.SubjectHuman {\n"
       "\t\tif plan.Action != \"planResolveHeldOperation\" {\n"
       "\t\t\treturn errcode.APPROVAL001\n\t\t}\n"
       "\t\t// The applicant's scope and MFA are rechecked at apply using their own session.\n"
       "\t\treturn nil\n\t}\n", "")],
     [(PLANS, "TestLegacyHumanApprovalIsRejected", "error = E-AUTH-002, want E-APPROVAL-001")]),
    ("R6AB-002 잠금 뒤 시각으로 만료 판단", APPLY,
     [("\tnow := clock.Now()\n", ""),
      ("\tapproval, err := rows.ApprovalForPlan(ctx, plan.ID)\n",
       "\tnow := clock.Now()\n\tapproval, err := rows.ApprovalForPlan(ctx, plan.ID)\n")],
     [(PLANS, "TestApprovalExpiryReadAfterLockWait", "approval expired during the lock wait")]),
    ("R6AB-002 소비 시 계획 만료 확인", APPLY,
     [("!plan.ExpiresAt.After(now) || plan.Phase != model.PlanReady", "plan.Phase != model.PlanReady")],
     [(PLANS, "TestApprovalExpiryReadAfterLockWait", "plan expired during the lock wait")]),
    *[(f"SEC-REQ-030 MCP 적용 승인 결속: {name}", APPLY, [(old, "")],
       [(PLANS, "TestApplyWithoutRefBindsPlanApproval", expect)]) for name, old, expect in [
        ("approvalRef 없으면 계획의 승인 사용", "\tif id == (work.ID{}) {\n\t\tid = approval.ID\n\t}\n",
         "error = E-APPROVAL-001, want <nil>"),
        ("다른 approvalRef 거부", "approval.ID != id || ", "error = <nil>, want E-APPROVAL-001"),
        ("다른 계획의 승인 거부", "approval.PlanID != plan.ID || ", "other plan approval: error = <nil>"),
        ("digest 일치", "approval.Digest != plan.Digest ||", "other digest approval: error = <nil>"),
        ("사람 MFA 결정", "approval.Receipt.ChallengeID == (model.ChallengeID{}) || approval.Decider == (model.SubjectID{}) || ",
         "undecided approval: error = <nil>"),
        ("거절된 승인 거부", "approval.Denied ||", "denied approval: error = <nil>"),
        ("1회 소비", "approval.Consumed || ", "consumed approval: error = <nil>"),
        ("만료", "!approval.ExpiresAt.After(now) || ", "expired approval: error = <nil>"),
    ]],
]


class HarnessError(Exception):
    pass


def tail(text, lines=30):
    return "\n".join(text.splitlines()[-lines:])


def run_tests(copy, package, tests):
    """Run tests of one package and return {test: (action, output)}; anything but a pass or fail is an error."""
    pattern = "^(" + "|".join(sorted(tests)) + ")$"
    try:
        process = subprocess.run(
            ["go", "test", "-json", "-count=1", f"-timeout={TEST_TIMEOUT}s", "-run", pattern, package],
            cwd=copy, capture_output=True, text=True, timeout=TEST_TIMEOUT + 300)
    except subprocess.TimeoutExpired as error:
        raise HarnessError(f"{package}: 시간 초과") from error
    actions, outputs, other, build_failed = {}, {test: [] for test in tests}, [], False
    for line in process.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            other.append(line)
            continue
        action, name = event.get("Action"), event.get("Test", "")
        top = name.split("/", 1)[0]
        if action == "build-fail" or event.get("FailedBuild"):
            build_failed = True
        if top in outputs:
            if action == "output":
                outputs[top].append(event.get("Output", ""))
            elif name == top and action in ("run", "pass", "fail", "skip"):
                actions.setdefault(top, []).append(action)
        elif action in ("output", "build-output"):
            other.append(event.get("Output", ""))
    log = "".join(other) + process.stderr
    every = log + "".join("".join(lines) for lines in outputs.values())
    if build_failed or "[build failed]" in log or "[setup failed]" in log:
        raise HarnessError(f"{package}: 빌드 실패\n{tail(log)}")
    if "panic: test timed out" in every:
        raise HarnessError(f"{package}: 시험 시간 초과\n{tail(every)}")
    results = {}
    for test in tests:
        seen = actions.get(test, [])
        if "run" not in seen or not set(seen) & {"pass", "fail", "skip"}:
            raise HarnessError(f"{package} {test}: 시험이 실행되지 않음\n{tail(log)}")
        if "skip" in seen:
            raise HarnessError(f"{package} {test}: 시험을 건너뜀")
        results[test] = ("fail" if "fail" in seen else "pass", "".join(outputs[test]))
    if process.returncode not in (0, 1) or (process.returncode == 1) != any(r[0] == "fail" for r in results.values()):
        raise HarnessError(f"{package}: go test 종료 코드 {process.returncode}\n{tail(log)}")
    unexpected = [line for line in log.splitlines() if line.strip() and not PACKAGE_SUMMARY.fullmatch(line)]
    if unexpected or re.search(r"^\s*(?:panic:|fatal error:)", every, re.MULTILINE):
        raise HarnessError(f"{package}: 시험 프로세스 오류\n{tail(every)}")
    return results


def run_suites(copy, suites):
    """Group (package, test, expect) suites by package; return {(package, test): (action, output)}."""
    packages = {}
    for package, test, _ in suites:
        packages.setdefault(package, set()).add(test)
    results = {}
    for package, tests in sorted(packages.items()):
        for test, result in run_tests(copy, package, tests).items():
            results[(package, test)] = result
    return results


def failures(output):
    return [line.strip() for line in output.splitlines()
            if line.strip() and not line.lstrip().startswith(("=== ", "--- ", "FAIL", "PASS", "ok "))]


def apply_edits(original, edits, name):
    mutated = original
    for old, new in edits:
        if mutated.count(old) != 1:
            raise HarnessError(f"변이 대상 불일치: {name}: {old[:60]!r}")
        mutated = mutated.replace(old, new)
    return mutated


def judge(suites, results):
    """Return (status, details) for one mutant. It is detected only when every guarding test failed on its
    expected assertion; a passing guard means it survived, any other failure is reported as such."""
    details = []
    for package, test, expect in suites:
        action, output = results[(package, test)]
        lines = failures(output) if action == "fail" else []
        matched = [line for line in lines if (match := ASSERTION.fullmatch(line)) and expect in match['message']]
        verdict = "검출" if matched else "다른 단언" if action == "fail" else "생존"
        details.append({"package": package, "test": test, "expect": expect, "verdict": verdict,
                        "assertion": matched[0] if matched else lines[:3]})
    verdicts = {detail["verdict"] for detail in details}
    status = "생존" if "생존" in verdicts else "다른 단언" if "다른 단언" in verdicts else "검출"
    return status, details


def describe(details):
    return "; ".join(f"{d['test']} {d['verdict']}: {d['assertion']}" for d in details)


def revision():
    """The commit under test and whether the checkout differs from it."""
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                                check=True).stdout.strip()
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=ROOT, capture_output=True, text=True,
                               check=True).stdout.strip() != ""
    except (OSError, subprocess.CalledProcessError):
        return None, None
    return commit, dirty


def write_report(path, report):
    if path:
        target = pathlib.Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def run(report):
    with tempfile.TemporaryDirectory(prefix="cn-mutation-") as scratch:
        copy = pathlib.Path(scratch) / "repo"
        try:
            with tempfile.TemporaryFile() as stream:
                subprocess.run(["git", "archive", report["commit"]], cwd=ROOT, stdout=stream, check=True)
                stream.seek(0)
                with tarfile.open(fileobj=stream) as committed:
                    committed.extractall(copy, filter="data")
        except (OSError, subprocess.CalledProcessError, tarfile.TarError) as error:
            raise HarnessError(f"기준 커밋의 시험 소스를 펼칠 수 없음: {error}") from error
        everything = sorted({suite for *_, suites in MUTANTS for suite in suites})
        baseline = run_suites(copy, everything)
        report["baseline"] = [f"{package} {test}" for package, test in sorted(baseline)]
        broken = [f"{package} {test}" for (package, test), (action, _) in sorted(baseline.items()) if action != "pass"]
        if broken:
            raise HarnessError(f"변이 전 기준 시험 실패: {', '.join(broken)}")
        for name, path, edits, suites in MUTANTS:
            target = copy / path
            original = target.read_text()
            target.write_text(apply_edits(original, edits, name))
            try:
                status, details = judge(suites, run_suites(copy, suites))
            finally:
                target.write_text(original)
            report["mutants"].append({"name": name, "file": path, "status": status, "suites": details})
            print(f"{status}\t{name}\t{describe(details)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--report", default=os.environ.get("CN_MUTATION_REPORT"))
    arguments = parser.parse_args()
    commit, dirty = revision()
    report = {"commit": commit, "dirty": dirty, "status": "error", "baseline": [], "mutants": []}
    print(json.dumps({"action": "checkout", "commit": commit, "dirty": dirty}), flush=True)
    try:
        if not commit or dirty is not False:
            raise HarnessError("변이 시험을 시작하려면 깨끗한 커밋이 필요함")
        run(report)
    except HarnessError as error:
        report["error"] = str(error)
    end_commit, end_dirty = revision()
    report["endCommit"], report["endDirty"] = end_commit, end_dirty
    if end_commit != commit or end_dirty is not False:
        report.setdefault("error", "변이 시험 시작과 판정의 깨끗한 커밋이 일치하지 않음")
    detected = sum(mutant["status"] == "검출" for mutant in report["mutants"])
    report["detected"], report["total"] = detected, len(MUTANTS)
    if "error" not in report:
        report["status"] = "passed" if detected == len(MUTANTS) else "failed"
    write_report(arguments.report, report)
    if "error" in report:
        print(f"하네스 오류: {report['error']}", file=sys.stderr)
        return 2
    print(f"변이 {len(MUTANTS)}건 중 {detected}건 검출 (커밋 {commit})")
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
