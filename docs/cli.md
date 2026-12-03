# Codename CLI 사용법

> 예제 규칙: ` ```console ` 블록에서 `$ `로 시작하는 줄은 명령이고 다음 `$ ` 줄 전까지는 그 명령이 터미널에 남기는 출력 전부다. 명령 끝의 `2>&1`은 stderr를 함께 보이고 `; echo $?`는 종료 코드를 덧붙인다. 모든 블록은 위에서부터 한 셸 세션으로 이어지며 [`test/contract/cli/docs_test.go`](../test/contract/cli/docs_test.go)가 가짜 관리 서버에 실행해 글자 그대로 비교한다.

알파 `codename`은 관리 API를 그대로 호출하는 사람·자동화용 CLI다. AI 클라이언트가 쓰는 로컬 서버는 [MCP 사용법](mcp.md#실행)을 본다.

## 연결 설정

설정 우선순위는 플래그 > `CODENAME_*` 환경 변수 > 저장 컨텍스트 > 기본값이다.

| 환경 변수 | 플래그 | 뜻 |
|---|---|---|
| `CODENAME_SERVER` | `--server` | 관리 HTTPS 출처. `https://호스트[:포트]`만 받고 경로·쿼리·사용자 정보는 거부한다 |
| `CODENAME_TOKEN` | 없음 | 자격. 이 값을 쓰면 `CODENAME_SERVER`가 실제 연결 출처와 같아야 한다 |
| `CODENAME_ORG`, `CODENAME_PROJECT`, `CODENAME_ENVIRONMENT` | `--org`, `--project`, `--environment` | 기본 조직·프로젝트·환경 UUID. 명령의 `--org-id` 같은 플래그와 위치 인자가 더 우선한다 |
| `CODENAME_CONTEXT` | `--context` | 저장 컨텍스트 이름 |
| `CODENAME_OUTPUT` | `-o`, `--output` | 출력 형식 `table`(기본), `json`, `yaml`, `ndjson` |
| `CODENAME_NONINTERACTIVE=1` | `--non-interactive` | 확인 프롬프트를 쓰지 않는다 |
| `CODENAME_CA_FILE` | 없음 | 사설 CA PEM의 절대 경로. `CODENAME_SERVER`와 함께 지정한다 |
| `LC_ALL`, `LC_MESSAGES`, `LANG` | `--lang` | `ko`로 시작하면 한국어, 그 밖에는 영어 메시지 |

`CODENAME_TOKEN`은 CI 비밀 저장소처럼 보호된 환경에서 주입하며, 아래 예제 세션에는 이미 들어 있다.
출처나 조직이 저장 컨텍스트·자격과 어긋나면 네트워크 호출 전에 `E-CLI-001`(종료 2)로 끝난다.

```console
$ export CODENAME_SERVER=https://manage.codename.example
$ export CODENAME_ORG=00000000-0000-4000-8000-000000000001
$ export CODENAME_PROJECT=00000000-0000-4000-8000-000000000002
$ export CODENAME_ENVIRONMENT=00000000-0000-4000-8000-000000000003
$ export LANG=ko_KR.UTF-8
```

### 저장 컨텍스트

사용자 설정 디렉터리의 `codename/contexts.json`(Linux 기본값 `~/.config/codename/contexts.json`)에 컨텍스트 이름별로 `server`, `organization`, `project`, `environment`, `output`, `credentialRef`, `caFile`을 둔다.
파일은 소유자 전용(0600)이어야 하고 디렉터리는 그룹·다른 사용자가 쓸 수 없어야 한다.
`codename context list`, `codename context show`, `codename context use <이름>`으로 확인하고 전환한다.
`codename context credential set`은 `credentialRef`가 있는 선택 컨텍스트에 대해, 그 `server`·`organization`과 같은 `CODENAME_SERVER`·`CODENAME_ORG`에서 `CODENAME_TOKEN`을 OS 키링에 저장한다. 그 뒤 이 컨텍스트는 환경 변수 없이 키링 자격을 쓴다.

## 관리 접속 확인

`codename status`는 `GET /api/v1/access`로 관리 접속 프로필, 공개 여부, 수신 주소·포트, 관리 TLS 종단, 관리자 MFA와 로그인 속도 제한 상태를 조회한다.
응답의 `publicExposure`가 `true`면 stderr에 공개 경고를 쓴다.
앱 상태는 `codename app status`, 사람 세션은 `codename auth status`로 조회한다.

```console
$ codename status 2>&1
경고: 관리 엔드포인트가 공개되어 있습니다.
- 계정 전체 추측 상한은 예약한 Argon2id 1칸의 처리량이다. 관리자 TOTP 필수(공개 노출의 전제)가 이 상한을 받친다.
- 공격 중 소유자의 로그인 성공은 12번 중 0번으로 측정됐다. 몰아치기가 이어지는 동안 소유자가 공개 경로로 들어오지 못할 수 있다.
- /64를 함께 쓰는 망의 사용자는 같은 한도를 나눈다. /53 이상을 가진 공격자는 출처 키를 바꿔 가며 시도할 수 있다.
- 기존 응답 시간 차는 남는다. 프록시 뒤에서는 여러 사용자가 한 출처로 보여 한도를 나눈다.
필드                        값
accessProfile             public
adminMfaConfigured        true
isolationProfile          standard
listenAddresses           ["203.0.113.10"]
listenPorts               [443,80]
loginRateLimitEnabled     true
managementOrigin          https://manage.codename.example
managementTlsTermination  local
publicExposure            true
```

## 출력 형식

- `table`: 객체는 `필드`·`값` 두 열, 목록은 `이름`·`ID`·`상태` 열로 쓴다. 중첩 값은 JSON으로 적는다.
- `json`: 응답 객체 하나를 키 순서대로 한 줄에 쓴다. 구조는 OpenAPI 응답 스키마와 같다.
- `yaml`: JSON과 같은 구조를 YAML로 쓴다.
- `ndjson`: `app logs`와 `operation wait` 전용이다. 다른 API 명령에서는 `E-CLI-001`(종료 2)이다.

자동화는 표의 열이나 번역 문구 대신 JSON 필드와 종료 코드로 분기한다.
응답에 자격 문자열이 섞여 있으면 출력하지 않고 `E-PLATFORM-001`(종료 9)로 끝난다.

```console
$ codename org list
이름      ID                                    상태
studio  00000000-0000-4000-8000-000000000001  Ready
$ codename org list -o json
{"items":[{"apiVersion":"codename.example/v1alpha1","kind":"Organization","metadata":{"createdAt":"2026-12-03T00:00:00Z","generation":1,"name":"studio","resourceVersion":"rv-1","uid":"00000000-0000-4000-8000-000000000001","updatedAt":"2026-12-03T00:00:00Z"},"spec":{},"status":{"conditions":[],"observedGeneration":1,"phase":"Ready"}}]}
```

## 계획 검토와 적용

변경 명령은 먼저 `ChangePlan`을 만든다. `codename plan show`로 차이·위험·digest를 검토하고, 검토한 digest를 큰따옴표째 `--if-match`에 넣어 `codename plan apply`로 적용한다.
적용 직전에 계획을 다시 조회해 digest가 다르면 적용 요청 없이 `E-PLAN-001`(종료 5)로 끝난다.

```console
$ codename plan show 00000000-0000-4000-8000-000000000041
필드          값
apiVersion  codename.example/v1alpha1
kind        ChangePlan
metadata    {"createdAt":"2026-12-03T00:00:00Z","environment":"00000000-0000-4000-8000-000000000003","generation":1,"name":"deploy-web","org":"00000000-0000-4000-8000-000000000001","project":"00000000-0000-4000-8000-000000000002","resourceVersion":"rv-1","uid":"00000000-0000-4000-8000-000000000041","updatedAt":"2026-12-03T00:00:00Z"}
spec        {"subjectRef":{"kind":"Application","uid":"00000000-0000-4000-8000-000000000042"}}
status      {"baseGeneration":7,"conditions":[],"diff":[],"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expiresAt":"2026-12-03T00:15:00Z","impact":"rolling","irreversible":false,"observedGeneration":1,"phase":"Ready","requiredApprovals":[],"risk":"change"}
$ codename plan apply 00000000-0000-4000-8000-000000000041 --if-match '"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"' --yes --no-wait 2>&1
변경 계획 검토 00000000-0000-4000-8000-000000000041 sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
관리 출처 https://manage.codename.example
조직 00000000-0000-4000-8000-000000000001
프로젝트 00000000-0000-4000-8000-000000000002
환경 00000000-0000-4000-8000-000000000003
대상 Application 00000000-0000-4000-8000-000000000042
필드          값
apiVersion  codename.example/v1alpha1
kind        Operation
metadata    {"createdAt":"2026-12-03T00:00:00Z","environment":"00000000-0000-4000-8000-000000000003","generation":1,"name":"deploy-web","org":"00000000-0000-4000-8000-000000000001","project":"00000000-0000-4000-8000-000000000002","resourceVersion":"rv-1","uid":"00000000-0000-4000-8000-000000000044","updatedAt":"2026-12-03T00:00:00Z"}
spec        {"planRef":"00000000-0000-4000-8000-000000000041","subjectRef":{"kind":"Application","uid":"00000000-0000-4000-8000-000000000042"},"type":"deploy"}
status      {"conditions":[],"observedGeneration":0,"phase":"Queued"}
```

- `--wait`(기본)는 작업이 끝날 때까지 기다리고 최종 `Operation`을 출력한다. `--no-wait`는 접수된 `Operation`을 바로 출력한다.
- `--timeout`(기본 10분)을 넘기면 `E-CLI-002`(종료 6)와 작업 ID를 남긴다. `codename operation wait <작업 ID>`로 이어서 추적한다.
- 작업이 `Failed`·`PartiallyApplied`·`Held`로 끝나면 `E-WORK-002`, `Cancelled`면 `E-WORK-003`이다(둘 다 종료 8).

## 비대화식 사용

- 비대화식 CLI는 `--from-stdin`, `--step-up-stdin`, `--totp-stdin` 또는 명령의 별도 입력 플래그로 지정한 경우에만 stdin을 읽는다.
- 일반 계획은 TTY에서 확인하거나 `--yes`를 사용한다. 파괴적 계획은 서버가 계획에 결속한 대상 이름과 정확히 일치해야 한다. 비대화식에서는 `--confirm <대상 이름>`을 사용한다.
- 동작별 MFA가 필요한 적용은 `E-AUTH-003`(종료 3)으로 끝난다. 일회 MFA 증거(43자)가 있으면 `--step-up-stdin`으로 stdin에서 넘긴다.
- 스크립트에는 `--non-interactive` 또는 `CODENAME_NONINTERACTIVE=1`을 붙이고 `-o json`으로 결과를 읽는다.

```console
$ codename plan apply 00000000-0000-4000-8000-000000000041 --if-match '"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"' --non-interactive -o json; echo $?
{"code":"E-CLI-001","detail":"필수 입력이 누락되었습니다 (--yes / --confirm)","retryable":false,"title":"잘못된 플래그·충돌 컨텍스트·필수 확인 누락","type":"https://docs.codename.example/problems/E-CLI-001"}
2
```

## 로그 읽기

`codename app logs`(단축 `codename logs`)는 앱 로그를 읽는다. 앱 ID는 위치 인자로 주고 조직·프로젝트·환경은 위 환경 변수에서 가져온다.
`--service`, `--release-ref`, `--from`·`--until`(RFC 3339), `--limit`(1~1000), `--cursor`로 범위를 좁힌다.

- `-o json`·`yaml`·`table`은 `items`·`cursor`·`truncated`가 있는 한 페이지다. 다음 페이지는 `cursor` 값을 `--cursor`에 넣는다.
- `-o ndjson`이나 `--follow`는 한 줄에 레코드 하나인 NDJSON 스트림이다. `kind`는 `log`, `gap`, `progress`, `heartbeat`, `end` 중 하나다.
- `end`의 `reason`이 `revoked`면 `E-STREAM-002`(종료 3), `unavailable`이거나 레코드가 줄 중간에서 끊기면 `E-PLATFORM-002`(종료 9)다.
- 로그 본문은 앱이 쓴 비신뢰 텍스트이며 `untrusted: true`인 `entry` 블록에 담긴다.

```console
$ codename logs 00000000-0000-4000-8000-000000000042 --limit 2 -o ndjson
{"kind":"log","cursor":"c1","at":"2026-12-03T00:00:00Z","stream":"runtime","entry":{"untrusted":true,"source":"runtime","text":"listening on :8080","truncated":false}}
{"kind":"log","cursor":"c2","at":"2026-12-03T00:00:01Z","stream":"runtime","entry":{"untrusted":true,"source":"runtime","text":"GET /healthz 200","truncated":false}}
{"kind":"end","at":"2026-12-03T00:00:01Z","cursor":"c2","reason":"complete"}
```

## 종료 코드

| 종료 | 뜻 | 대표 오류 코드 |
|---|---|---|
| 0 | 성공. `--no-wait`는 접수 성공 | |
| 1 | 요청 실패 | `E-REQ-006`, `E-AUTH-004` |
| 2 | 잘못된 명령·요청, 확인 누락 | `E-CLI-001`, `E-REQ-001` |
| 3 | 인증·권한 | `E-AUTH-001`, `E-AUTH-002`, `E-AUTH-003`, `E-STREAM-002` |
| 4 | 대상 없음 | `E-RES-001` |
| 5 | 충돌·전제 조건 실패 | `E-RES-002`, `E-PLAN-001` |
| 6 | 대기 시간 초과·중단 | `E-CLI-002` |
| 7 | 사람 승인 필요 | `E-APPROVAL-001` |
| 8 | 원격 작업 실패 | `E-WORK-002`, `E-WORK-003` |
| 9 | 서버·연결 실패 | `E-PLATFORM-001`, `E-PLATFORM-002` |
| 10 | `spec diff --exit-code`에서 차이 있음 | |

오류 코드와 종료 코드의 전체 대응은 [오류 레지스트리](../internal/platform/errcode/registry.go)가 정본이다.
`-o json`·`-o yaml`이면 오류를 Problem 객체로 stdout에 쓰고, `table`·`ndjson`이면 stderr에 `코드  설명  문서 주소`와 요청 ID를 쓴다.
MCP 도구의 같은 오류는 [MCP 오류 대응](mcp.md#오류-대응)을 본다.

```console
$ codename plan show 00000000-0000-4000-8000-000000000049 2>&1; echo $?
E-RES-001 존재하지 않거나 숨겨진 자원
원인 존재하지 않거나 숨겨진 자원
영향 명령이 완료되지 않았습니다
해결 다시 시도하기 전에 이 코드의 복구 절차를 확인하세요
자세히 https://docs.codename.example/problems/E-RES-001
요청 00000000-0000-4000-8000-000000000005
4
```


## 사람 세션과 동작별 MFA

- `auth login --from-stdin`은 `account`, `password`, `totp`를 담은 JSON을 읽는다. 로그인 세션은 선택한 컨텍스트의 키링에 보관한다.
- `approval approve`와 `approval deny`에는 검토한 `--if-match`를 넘긴다. CLI는 승인 ID와 계획 digest에 결속한 MFA를 요청한다.
- `token create`와 `token revoke`는 보낼 JSON 본문의 digest에 MFA를 결속한다. 발급한 토큰은 `--credential-file`로 새 비공개 파일에 저장한다.
- 등록 토큰은 `token create --kind enrollment --target-kind Server --target-id <서버 UUID> --roles workload --ttl 2m --credential-file <새 파일>`로 발급한다. 클러스터는 `--target-kind Cluster --roles cluster-connector`를 사용한다. 기본 유효 기간은 10분이며 1분부터 10분까지 지정할 수 있다. 발급 응답의 등록 URL과 CA 지문을 에이전트 설치에 사용한다.
- 비대화식 MFA는 JSON 본문을 `--request-file`로 지정하고 `--totp-stdin`으로 코드 한 줄을 넘긴다. 대화식에서는 CLI가 TTY로 코드를 묻는다.
- 사람의 `secret set`과 백업 계획에는 적용할 계획 digest에 결속한 MFA가 필요하다. 입력을 stdin으로 읽는 동안에도 CLI는 제어 TTY로 TOTP를 묻는다. TTY가 없는 경우 계획만 만든 뒤 `plan apply --totp-stdin`으로 적용한다.
- 별도 동작 증명은 `auth reauth --proof-file <경로> --from-stdin`에 `intent`와 `totp`를 담은 JSON을 넘긴다. `--step-up-file`로 읽은 증명 파일은 삭제한다.
