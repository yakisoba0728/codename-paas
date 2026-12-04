# 보안 부정 시험

저장소 루트에서 `./test/security/run`을 실행한다. PR 공통 게이트의 `make test-security`는 같은 시험을 실행하고 변이별 판정, 실패한 단언, 커밋 SHA를 증거 디렉터리의 `mutation.json`에 남긴다. 하네스를 직접 실행할 때는 `--report` 또는 `CN_MUTATION_REPORT`로 같은 파일을 쓸 수 있다.

변이는 지정한 시험이 모두 `go test -json`에서 실행되고 기대 단언으로 실패해야 검출이다. 다른 단언으로 실패하거나 통과하면 미검출(종료 코드 1)이고, 변이 전 기준 실패, 빌드 실패, 시간 초과, 시험 미실행·건너뜀은 하네스 오류(종료 코드 2)다. `run`은 변이를 돌리기 전에 `mcp/test_mutation.py`로 이 판정 규칙을 작은 Go 모듈에서 먼저 확인한다.

| 요구 사항 | 시험 | 거부 관측 |
| --- | --- | --- |
| SEC-REQ-010·011 | egress | 허용 범위 이탈, 사설·메타데이터 주소, DNS 재해석, 리다이렉트, 응답 한도 위반을 거부한다. |
| SEC-REQ-001·027 | argv | 셸·스크립트·비허용 옵션·환경을 차단하고 실행 시간과 입출력 한도를 적용한다. |
| SEC-REQ-009 | 로그 | 카나리, 인증 값, 터미널 제어 문자가 JSON 로그에 나타나지 않는다. |
| SEC-REQ-024·030 | MCP | D-063 읽기 전용 프로필에서 쓰기 도구 등록을 막고, 비신뢰 출력의 제어 문자·카나리를 지운다. `approvalRef` 없는 적용은 계획에 결속된 사람 승인만 한 번 소비하고, 계획 생성자의 자기 승인과 잠금 대기 중 만료된 승인을 거부한다. `mcp/mutation.py`가 보호 코드를 하나씩 지운 변이를 모두 검출해야 한다. |

### 출시 후보 권고 원장

후보 작업 트리에서 Python 3, 고정 Go 및 Docker를 사용할 수 있어야 한다. 출시 등록 시험에 맞춰 아래처럼 실행한다.

```bash
umask 022
export CODENAME_TEST_POSTGRES=1 CODENAME_TEST_DIND=1 CODENAME_TEST_BUILDKIT=1
export CODENAME_TEST_PRIVATE_REGISTRY=1 CODENAME_TEST_R2_PRODUCT=1 CODENAME_TEST_R4_WORKER=1
export TESTCONTAINERS_RYUK_DISABLED=true GOMAXPROCS=4 GOFLAGS=-p=2
export CN_TEST_GOOSE="$(scripts/ci/install-tool goose)"
export CODENAME_IR0_GATE_ID="cn-rc-ledger-$(date -u +%Y%m%dT%H%M%SZ)-$$"
make test-rc-ledger RC_STRICT=1 RC_EVIDENCE_DIR=/tmp/cn-rc-ledger
```

`CN_TEST_GOOSE`는 내보낸 작업 트리에서도 읽을 수 있는 고정 goose의 절대 경로다. `CODENAME_TEST_BUILDKIT`은 등록한 빌더 여정에 필요하다. `CODENAME_TEST_PRIVATE_REGISTRY`는 별도의 PostgreSQL `TestPostgresSupplyREST/PrivateArtifact`와 개인 레지스트리 시험에 사용한다. Go, Docker와 이미지 설정은 격리 랩의 고정 도구·이미지를 따른다. `CODENAME_IR0_GATE_ID`로 이 실행의 Docker 자원을 조회한다.

`make test-rc-ledger`는 `test/security/rc/advisories.tsv`의 Critical 권고 96건을 고정 SHA-256으로 확인한다.
검사기는 `git rev-parse HEAD`와 `git status --porcelain`으로 후보 커밋과 작업 트리를 직접 확인한다.
원장 입력(`advisories.tsv`, `cells.tsv`, `cases.json`)과 `RELEASE`는 작업 트리가 아니라 후보 커밋에서 읽는다. 후보 커밋의 `test/security/rc/` 항목과 `RELEASE`는 모두 일반 파일(모드 100644)이어야 하고, 심링크가 있으면 판정하지 않고 실패한다.
후보 커밋을 `git archive`로 내보내 등록된 Go 시험을 패키지별 바이너리로 빌드해 실행하고, `test2json` 이벤트를 `rc-go-test/`에 남긴다. `test/e2e`의 `integration` 단독 태그 런타임 시험은 빌더와 백업 여정의 합이 10분을 넘으므로, 하나의 바이너리를 재사용해 최상위 시험별로 실행한다.
내보낸 파일 목록과 내용은 후보 커밋 트리와 같아야 한다. `.gitattributes`의 `export-ignore`·`export-subst` 등으로 달라지거나 등록 시험 패키지 아래에 심링크가 있으면 판정하지 않는다.
같은 내보내기에서 필수 보안 게이트 `scripts/ci/check sec`를 실행해 `rc-security-gate.log`에 남긴다. 이 게이트가 실패하면 준비 완료가 아니다.
`RC_EVIDENCE_DIR`에 `rc-security.json`과 공개용 최소 증거 `rc-security-public.json`(권고 ID·원인 클래스·시험 ID·결과·판정 출시 버전·후보 출시 버전)을 작성한다.
시작할 때 이전 실행의 보고서를 먼저, 로그를 그다음에 지운다. 이번 실행의 보고서와 로그는 한 임시 디렉터리에서 만든 뒤 로그를 먼저 옮기고 두 보고서를 마지막에 옮긴다. 그래서 옮기는 도중 중단돼도 보고서가 있으면 그 보고서가 가리키는 로그가 있다. 증거 디렉터리에 미리 있던 실행 기록은 판정에 쓰지 않는다.
`RC_STRICT=1`이면 미등록·미실행·실패·부분 관측, 보안 게이트 실패 또는 작업 트리 변경이 하나라도 있을 때 사유를 출력하고 종료 코드 1을 반환한다.
후보 출시 버전은 후보 커밋의 `RELEASE` 파일이 정한다. 이 파일은 06 §1.5의 공개 버전(`v0.1`~`v0.8`, `1.0`) 하나를 한 줄로 적고, 시험 변경 게이트가 보호한다. 파일이 없거나 값이 목록 밖이면 판정하지 않고 실패한다.
원장은 그 버전까지의 셀을 필수로 판정하고, 필수 시험이 0건이면 실패한다. 뒤 버전의 셀은 `후속 버전(미출시) 셀`로 따로 세며 통과로 집계하지 않는다.
`RC_RELEASE`는 더 높은 출시 버전으로 미리 판정할 때만 쓰며, 후보 출시 버전보다 낮은 값은 거부한다. RC 경로(`make test-e2e`)는 버전을 따로 넘기지 않고 같은 `RELEASE`로 판정한다. IR-6 회차 검증은 보고서의 판정 출시 버전(`release`)과 후보 출시 버전(`candidate_release`)이 모두 `RELEASE`와 같은지 확인한다.

`cells.tsv`는 권고마다 필수 셀과 그 셀을 검증하는 연결 시험군을 적는다. 셀은 원장의 필수 셀 문자열을 쉼표와 중점으로 나눈 항목이며, 버전이 없는 항목은 앞 항목의 버전을 잇는다(`v0.1 CP·런타임` → `v0.1 CP`, `v0.1 런타임`).
검사기는 권고의 모든 필수 셀에 시험군이 있고, 원장에 연결된 시험군이 모두 한 셀 이상에 배정됐는지 확인한다. 각 셀의 시험군은 연결 시험군 중 다음 기준에 맞는 것과 정확히 같아야 하며, 다르면 판정하지 않고 실패한다.

- UI 시험군은 웹 셀에서 웹 렌더링으로 검증한다. CP 셀에서는 같은 목적을 CLI·API·MCP 진입점에서 검증한다(06 §11.1).
- E2E-07은 v0.4 프리뷰 셀에만, UP-F-02는 제품 산출물인 CP·런타임 셀에만 둔다(06 §6.1, §7.2).
- CT 시험군은 웹 셀에 두지 않는다. CT-VOL-01은 Ingress 셀에, CT-EDGE-01은 볼륨 셀에 두지 않는다(06 §2.2).
- E2E-01은 설치 여정이므로 초대·OIDC 셀에 두지 않는다. 이 셀은 E2E-25가 검증한다(06 §5.2 SEC-REQ-014).

`cases.json`은 권고 ID를 키로 쓴다. 각 항목에는 배정된 `suite`와 `cell`, `required_scope`, 정확한 Go `package`와 `test`가 필요하다.
`test`는 권고 ID를 하위 시험 이름의 한 요소로 둔다. 등록한 시험은 정상 대조군, 거부 판정, 거부 뒤의 효과를 함께 확인하고 시험 로그에 남긴다. 런타임 셀은 실제 런타임 통합 시험으로 `integration` 태그에서 실행하며 CP 전용 `e2e` 태그를 함께 쓰지 않는다. 같은 하위 시험은 효과 단언을 마친 뒤 `runtime effect:` 뒤에 직접 확인한 상태를 남긴다. 실행 태그 또는 해당 관측이 없으면 부분 관측으로 집계하고 엄격 판정을 실패시킨다.
권고가 요구하는 관측 중 일부만 확인하는 시험은 `partial`에 빠진 관측을 적는다. 이 시험은 `partial` 결과로 따로 세며 통과로 집계하지 않는다. 사유가 비었거나 문자열이 아닌 `partial`은 등록 오류로 거부한다.
`test/security/rc/` 아래 파일과 `RELEASE`는 시험 변경 게이트가 보호한다. 바꾸려면 `Test-Change-Reason` 트레일러가 필요하다. 게이트는 `cases.json`의 `partial` 삭제를 `부분 관측 표시 삭제`로, `cells.tsv`의 셀 배정 감소를 `셀 배정 축소`로 따로 표시한다.
보호 경로와 그 상위 디렉터리가 기준이나 후보에서 심링크이거나, 변경으로 심링크가 되거나 심링크에서 바뀌면 게이트는 사유와 관계없이 실패한다.
시험의 후보 digest는 후보 커밋에서 빌드한 시험 바이너리의 SHA-256이다.
공통 시험군 이름만 명시된 권고는 개별 사례로 집계하지 않는다.
`python3 -I test/security/rc/test_evidence.py`는 위조 기록, 커밋되지 않은 시험, 실패·건너뜀·관측 누락·부분 관측과 빈 부분 관측 사유, 보안 게이트 실패, 지원하지 않는 출시 버전과 실패한 재실행의 이전 결과, 결과 이동·정리 중단 뒤 로그 없는 보고서, 출시 버전 파일 누락·오류와 후보보다 낮은 지정 버전, 작업 트리에서만 바꾼 원장 입력·출시 버전 파일, 셀 배정 오류와 배정 규칙 위반, 심링크로 옮긴 원장 입력·출시 버전 파일·원장 디렉터리, `.gitattributes`로 달라진 내보내기, 심링크로 둔 등록 시험을 검사한다.
