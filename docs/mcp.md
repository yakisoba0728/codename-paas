# Codename MCP 사용법

> 예제 규칙: `<!-- mcp:request -->`와 `<!-- mcp:response -->` 주석 바로 뒤의 ` ```json ` 블록은 한 세션에서 차례로 주고받는 JSON-RPC 요청과 응답 전체다. [`test/contract/mcp/docs_test.go`](../test/contract/mcp/docs_test.go)가 가짜 관리 서버로 재생해 구조를 그대로 비교하며, 값이 바뀌는 필드는 없다.

알파의 `codename mcp serve`는 AI 클라이언트가 실행하는 로컬 stdio MCP 서버다. 관리 API를 CLI와 같은 생성 클라이언트로 호출한다.
사람이 쓰는 명령과 연결 설정은 [CLI 사용법](cli.md#연결-설정)을 본다.

## 실행

- AI 클라이언트에 stdio 서버 명령 `codename mcp serve`를 등록한다. `--toolsets`에 쉼표로 구분한 도구 묶음을 지정할 수 있다.
- 관리 출처는 `CODENAME_SERVER` 또는 저장 컨텍스트의 `server`다. 둘 다 있으면 같아야 한다.
- 자격은 `CODENAME_TOKEN` 또는 컨텍스트의 키링 자격이며, 사람이 발급한 AI 토큰(`cdn_ai_`로 시작)만 받는다. 다른 자격이면 시작하지 않고 종료 3으로 끝난다.
- 사설 CA는 CLI와 같이 `CODENAME_CA_FILE`(절대 경로) 또는 컨텍스트의 `caFile`로 지정한다.
- 시작 실패는 stderr에 한 줄로 알리고 종료 2(인수·출처·컨텍스트), 3(자격), 9(CA·명세·전송)로 끝난다.
- stdout은 JSON-RPC 전용이다. 요청 하나를 한 줄 JSON으로 stdin에 쓰고 응답 한 줄을 읽는다. 한 줄이 128 KiB를 넘으면 세션을 끝낸다. 아래 예제는 읽기 쉽게 줄을 나눴다.

## 세션 시작

지원하는 프로토콜 버전은 `2026-07-28` 하나다. 모든 요청의 `params._meta`에 프로토콜 버전, 클라이언트 능력, 클라이언트 정보를 넣어야 하며 빠지면 JSON-RPC 오류로 거부한다.
첫 요청은 `server/discover`이고 응답의 `serverInfo.name`은 `codename`이다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "server/discover",
  "params": {
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "resultType": "complete",
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "codename", "version": "0.1.0"}},
    "ttlMs": 0,
    "cacheScope": "public",
    "supportedVersions": ["2026-07-28"],
    "capabilities": {"logging": {}, "tools": {"listChanged": true}}
  }
}
```

## 도구 묶음과 알파 읽기 전용 게이트

도구 이름은 `<리소스>_<동사>` 형식이며 OpenAPI 작업과 1:1로 대응한다. 도구 묶음(toolset)은 다음과 같다.

| toolset | 범위 |
|---|---|
| `read` | 조회 등급(`x-codename-risk: read`) 작업 전체. 조회 도구는 자기 도메인 묶음과 `read`에 함께 속한다 |
| `deploy` | 배포·롤백·재시작·스케일·취소 |
| `config` | 설정·시크릿 참조·선언·소스·레지스트리·알림 |
| `routes` | 도메인·TLS·터널·DNS 공급자 |
| `servers` | 서버·클러스터·배치 |
| `backups` | 백업·검증·복원 |

기본 묶음은 `read` + `deploy`다. 서버는 세션을 열 때 관리 API에서 인증한 토큰의 도구 묶음·권한·위험 상한을 확인하고, 로컬에서 선택한 묶음과 겹치는 도구만 등록한다. 읽기 권한 전체가 있는 읽기 전용 토큰은 기본 묶음에서 최대 64개를 볼 수 있다. A.9.1의 v0.1 카탈로그는 100개다. 개별 세션에 표시되는 수는 토큰에 위임한 권한과 선택한 묶음에 따라 달라진다. 관리 API는 호출마다 대상 범위와 현재 정책을 검사한다.

쓰기 도구는 검토할 `ChangePlan`을 돌려준다. 적용하려면 별도로 `plan_apply`에 계획 ID, 동일한 digest, 멱등 키를 보낸다. MCP는 계획 ID를 받는 도구에서 계획의 원래 작업을 확인한다. 원래 도구가 이 세션에 활성화되지 않았으면 `E-AI-002`를 반환한다. `read`가 로컬 선택과 토큰 묶음 양쪽에 있는 세션에서는 API의 읽기 인가를 통과한 계획을 `plan_show`로 조회할 수 있다. 관리 API는 적용 요청을 수락하기 전에 원래 작업의 권한과 현재 정책을 다시 검사한다. 민감·파괴적 계획은 사람이 동작별 MFA로 승인해야 적용할 수 있다. 승인 도구는 사람용 CLI에 있다.

D-063의 알파 읽기 전용 프로필은 `codename mcp serve --toolsets=read`로 실행한다. 이 프로필은 토큰에 위임된 읽기 도구를 등록하며 상한은 읽기 도구 64개다. 아래 예제는 이 프로필에서 `plan_apply`를 이름으로 호출했을 때의 응답이다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "plan_apply",
    "arguments": {
      "planId": "00000000-0000-4000-8000-000000000041",
      "If-Match": "\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
      "Idempotency-Key": "example-apply-key"
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": "E-MCP-001"}}
```

## 도구 호출

- `inputSchema`는 `additionalProperties: false`인 객체다. 경로·쿼리 매개변수와 `If-Match`·`Idempotency-Key`는 OpenAPI 이름 그대로 최상위 인자이고, 요청 본문은 `body` 하나로 받는다.
- 서버가 정하는 `scope`, 사람 전용 헤더 `Codename-Step-Up`·`Codename-Confirmation`, 사람 승인 근거 `approvalRef`, 로그의 `follow`는 도구 입력이 아니다. 이런 인자나 모르는 인자를 넣으면 `E-MCP-001`로 거부한다.
- 정상 결과는 REST 응답과 같은 JSON을 `structuredContent`에 담고 `content`는 비운다. 돌려주기 전에 모든 문자열에서 ANSI·제어 문자를 지우고 자격 문자열을 `[REDACTED]`로 가린다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "plan_show",
    "arguments": {"planId": "00000000-0000-4000-8000-000000000041"},
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "codename", "version": "0.1.0"}},
    "content": [],
    "structuredContent": {
      "apiVersion": "codename.example/v1alpha1",
      "kind": "ChangePlan",
      "metadata": {
        "uid": "00000000-0000-4000-8000-000000000041",
        "name": "deploy-web",
        "generation": 1,
        "resourceVersion": "rv-1",
        "createdAt": "2026-12-03T00:00:00Z",
        "updatedAt": "2026-12-03T00:00:00Z",
        "org": "00000000-0000-4000-8000-000000000001",
        "project": "00000000-0000-4000-8000-000000000002",
        "environment": "00000000-0000-4000-8000-000000000003"
      },
      "spec": {"subjectRef": {"kind": "Application", "uid": "00000000-0000-4000-8000-000000000042"}},
      "status": {
        "phase": "Ready",
        "observedGeneration": 1,
        "conditions": [],
        "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "diff": [],
        "impact": "rolling",
        "risk": "change",
        "irreversible": false,
        "expiresAt": "2026-12-03T00:15:00Z",
        "baseGeneration": 7,
        "requiredApprovals": []
      }
    },
    "resultType": "complete"
  }
}
```

## 로그 읽기

`app_logs`는 상한이 있는 JSON 조회만 한다.

- `limit`을 생략하면 100개를 요청하고, `from`·`cursor`를 모두 생략하면 `until`(없으면 현재)까지의 최근 15분을 요청한다. `limit`은 1~200이며 범위를 벗어나면 `E-MCP-001`이다.
- 받은 레코드가 `limit`보다 많으면 `limit`개만 돌려주고, `cursor`를 마지막으로 돌려준 레코드의 커서로 바꾸고 `truncated: true`로 표시한다.
- 로그 본문은 `{untrusted: true, source, text, truncated}` 블록이다. ANSI·제어 문자를 지우고 자격·카나리 문자열을 `[REDACTED]`로 가린다. `source`는 REST가 보낸 값 대신 레코드의 `stream`(`runtime`, `build`)으로 다시 정한다.
- 한 응답의 비신뢰 텍스트는 합해서 16 KiB까지다. 넘치면 UTF-8 경계에서 자르고 그 블록과 페이지에 `truncated: true`를 표시한다.

아래 응답은 관리 서버가 `\u001b[32mlistening\u001b[0m on :8080`과 `token=synthetic-canary ready`를 보낸 경우다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "tools/call",
  "params": {
    "name": "app_logs",
    "arguments": {
      "orgId": "00000000-0000-4000-8000-000000000001",
      "projectId": "00000000-0000-4000-8000-000000000002",
      "environmentId": "00000000-0000-4000-8000-000000000003",
      "appId": "00000000-0000-4000-8000-000000000042"
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "result": {
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "codename", "version": "0.1.0"}},
    "content": [],
    "structuredContent": {
      "items": [
        {
          "kind": "log",
          "cursor": "c1",
          "at": "2026-12-03T00:00:00Z",
          "stream": "runtime",
          "entry": {"untrusted": true, "source": "runtime", "text": "listening on :8080", "truncated": false}
        },
        {
          "kind": "log",
          "cursor": "c2",
          "at": "2026-12-03T00:00:00Z",
          "stream": "runtime",
          "entry": {"untrusted": true, "source": "runtime", "text": "[REDACTED] ready", "truncated": false}
        }
      ],
      "cursor": "c2",
      "truncated": false
    },
    "resultType": "complete"
  }
}
```

`follow`는 입력이 아니므로 스트리밍 요청은 거부한다. 계속 읽으려면 `cursor`로 다음 페이지를 요청한다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "tools/call",
  "params": {
    "name": "app_logs",
    "arguments": {
      "orgId": "00000000-0000-4000-8000-000000000001",
      "projectId": "00000000-0000-4000-8000-000000000002",
      "environmentId": "00000000-0000-4000-8000-000000000003",
      "appId": "00000000-0000-4000-8000-000000000042",
      "follow": true
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{"jsonrpc": "2.0", "id": 5, "error": {"code": -32602, "message": "E-MCP-001"}}
```

## 오류 대응

오류 코드의 뜻은 CLI와 같은 레지스트리를 쓴다([CLI 종료 코드](cli.md#종료-코드)).

| 상황 | MCP 응답 |
|---|---|
| 정상 | `result.structuredContent`에 REST와 같은 JSON |
| 관리 서버의 업무 거부(Problem) | `result.isError: true`, `structuredContent`에 Problem. `E-AUTH-003`이면 사람용 CLI의 `codename auth reauth` 안내를 `content`에 덧붙인다 |
| 인자 오류, 모르는 도구, 등록하지 않은 쓰기 도구 | JSON-RPC 오류 `-32602`, 메시지 `E-MCP-001` |
| 관리 서버 연결 실패·15초 초과, 형식이 맞지 않거나 1 MiB를 넘는 응답 | JSON-RPC 오류 `-32603`, 메시지 `E-MCP-002` |

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "method": "tools/call",
  "params": {
    "name": "operation_show",
    "arguments": {"operationId": "00000000-0000-4000-8000-000000000049"},
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "result": {
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "codename", "version": "0.1.0"}},
    "content": [],
    "structuredContent": {
      "type": "about:blank",
      "title": "찾을 수 없음",
      "status": 404,
      "detail": "요청한 작업을 찾을 수 없습니다.",
      "instance": "/api/v1/operations/00000000-0000-4000-8000-000000000049",
      "code": "E-RES-001",
      "requestId": "00000000-0000-4000-8000-000000000001",
      "retryable": false
    },
    "isError": true,
    "resultType": "complete"
  }
}
```

관리 서버가 Problem이 아닌 응답(예: HTML 502)을 보내면 내용을 전달하지 않는다.

<!-- mcp:request -->
```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "operation_show",
    "arguments": {"operationId": "00000000-0000-4000-8000-000000000050"},
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
      "io.modelcontextprotocol/clientInfo": {"name": "example-client", "version": "1.0.0"}
    }
  }
}
```

<!-- mcp:response -->
```json
{"jsonrpc": "2.0", "id": 7, "error": {"code": -32603, "message": "E-MCP-002"}}
```
