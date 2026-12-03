"""Remove each CLI/MCP safeguard, and the approval binding MCP apply relies on, and require the guarding tests to fail."""

import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]

MUTANTS = [
    ("D-063 읽기 도구만 등록", "internal/client/mcp/catalog.go",
     'return op.Risk == "read" && slices.ContainsFunc(', "return slices.ContainsFunc(",
     [("./internal/client/mcp", "TestCatalogRegistersReadToolsOnly"),
      ("./test/contract/mcp", "TestStdioCatalog|TestStdioWriteToolsDisabled")]),
    ("SEC-REQ-024 모든 문자열 정제", "internal/client/mcp/result.go",
     "if !validSchema(t.output, payload) || !sanitize(payload) {", "if !validSchema(t.output, payload) {",
     [("./internal/client/mcp", "TestResultSanitizesEveryString")]),
    ("SEC-REQ-024 제어 문자 키 거부", "internal/client/mcp/result.go",
     "\t\t\tif redactText(key, maxAPIResponse) != key {\n\t\t\t\treturn false\n\t\t\t}\n", "",
     [("./internal/client/mcp", "TestResultSanitizesEveryString")]),
    ("SEC-REQ-024 정제 뒤 출력 스키마 재검증", "internal/client/mcp/result.go",
     "\t\tif !validSchema(t.output, payload) {\n\t\t\treturn nil, internalError()\n\t\t}\n"
     "\t\treturn &mcpsdk.CallToolResult{StructuredContent: payload}, nil",
     "\t\treturn &mcpsdk.CallToolResult{StructuredContent: payload}, nil",
     [("./internal/client/mcp", "TestResultRevalidatesSanitizedOutput")]),
    ("SEC-REQ-024 서버 파생 scope 입력 제외", "internal/client/mcp/schema.go",
     'return name != "scope" && (operation != "getAppLogs" || name != "follow")',
     'return operation != "getAppLogs" || name != "follow"',
     [("./test/contract/mcp", "TestStdioCatalog|TestSecurity_PromptInjectionAndStepUp")]),
    ("IR6-B-01 CLI 본문 그대로 전달", "internal/client/cli/catalog.gen.go",
     'api.PlanAppDeleteWithBody(ctx, input.ids[0], input.ids[1], input.ids[2], input.ids[3], &params, "application/json", '
     "bytes.NewReader(input.body))",
     'api.PlanAppDelete(ctx, input.ids[0], input.ids[1], input.ids[2], input.ids[3], &params, '
     "client.PlanAppDeleteJSONRequestBody{})",
     [("./test/contract/cli", "TestRequestBodyIsForwardedVerbatim")]),
    *[(f"SEC-REQ-030 MCP 적용 승인 결속: {name}", "internal/domain/plans/apply.go", old, new,
       [("./internal/domain/plans", "TestApplyWithoutRefBindsPlanApproval")]) for name, old, new in [
        ("approvalRef 없으면 계획의 승인 사용", "\tif id == (work.ID{}) {\n\t\tid = approval.ID\n\t}\n", ""),
        ("다른 approvalRef 거부", "approval.ID != id || ", ""),
        ("다른 계획의 승인 거부", "approval.PlanID != plan.ID || ", ""),
        ("digest 일치", "approval.Digest != plan.Digest ||", ""),
        ("사람 MFA 결정", "approval.Receipt.ChallengeID == (model.ChallengeID{}) || approval.Decider == (model.SubjectID{}) || ", ""),
        ("거절된 승인 거부", "approval.Denied ||", ""),
        ("1회 소비", "approval.Consumed || ", ""),
        ("만료", "!approval.ExpiresAt.After(now) || ", ""),
    ]],
]


def passes(copy, package, run):
    return subprocess.run(["go", "test", "-count=1", "-run", f"^({run})$", package], cwd=copy,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def main():
    with tempfile.TemporaryDirectory(prefix="cn-mutation-") as scratch:
        copy = pathlib.Path(scratch) / "repo"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "bin", "dist"), symlinks=True)
        suites = {suite for *_, mutant_suites in MUTANTS for suite in mutant_suites}
        if not all(passes(copy, package, run) for package, run in sorted(suites)):
            print("변이 전 기준 시험 실패", file=sys.stderr)
            return 2
        survivors = 0
        for name, path, old, new, suites in MUTANTS:
            target = copy / path
            original = target.read_text()
            if original.count(old) != 1:
                print(f"변이 대상 불일치: {name}", file=sys.stderr)
                return 2
            target.write_text(original.replace(old, new))
            killed = not any(passes(copy, package, run) for package, run in suites)
            target.write_text(original)
            survivors += not killed
            print(f"{'검출' if killed else '생존'}\t{name}")
        return 1 if survivors else 0


if __name__ == "__main__":
    sys.exit(main())
