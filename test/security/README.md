# 보안 부정 시험

저장소 루트에서 `./test/security/run`을 실행한다.

| 요구 사항 | 시험 | 거부 관측 |
| --- | --- | --- |
| SEC-REQ-010·011 | egress | 허용 범위 이탈, 사설·메타데이터 주소, DNS 재해석, 리다이렉트, 응답 한도 위반을 거부한다. |
| SEC-REQ-001·027 | argv | 셸·스크립트·비허용 옵션·환경을 차단하고 실행 시간과 입출력 한도를 적용한다. |
| SEC-REQ-009 | 로그 | 카나리, 인증 값, 터미널 제어 문자가 JSON 로그에 나타나지 않는다. |
| SEC-REQ-024·030 | MCP | D-063 대체 게이트로 읽기 도구만 등록하고, 비신뢰 출력의 제어 문자·카나리를 지운다. `approvalRef` 없는 적용은 계획에 결속된 사람 승인만 한 번 소비한다. `mcp/mutation.py`가 보호 코드를 하나씩 지운 변이를 모두 검출해야 한다. |

### 출시 후보 권고 원장

`make test-rc-ledger`는 `test/security/rc/advisories.tsv`의 Critical 권고 96건을 고정 SHA-256으로 확인한다.
`RC_EVIDENCE_DIR`에서 실행 결과를 읽어 `rc-security.json`을 작성하고 개별 시험이 없는 권고 ID를 출력한다.
`RC_STRICT=1`이면 미등록·미실행·실패 또는 작업 트리 변경이 하나라도 있을 때 종료 코드 1을 반환한다.

`cases.json`은 권고 ID를 키로 쓴다. 각 항목에는 `suite`, `cell`, `required_scope`, 정확한 Go `package`와 `test`가 필요하다.
`cell`은 원장의 필수 셀 문자열에서 쉼표와 중점을 기준으로 나눈 항목이다. 등록한 시험은 해당 권고의 정상 대조군, 거부 판정, 효과 0을 함께 검증한다.
후보 CI는 `go test -json -count=1` 이벤트 파일과 `case-executions.json` 배열을 같은 증거 디렉터리에 둔다.
실행 배열의 각 행에는 `advisory_id`, `suite`, `cell`, `package`, `test`, `candidate_sha`, `dirty`, `status`, `environment`, `observations`, `log`, `log_sha256`이 필요하다.
검사기는 등록된 시험의 실제 실행 및 최종 이벤트, 패키지 결과, 로그 SHA-256, 작업 트리 상태와 후보 커밋을 대조한다.
공통 시험군 이름만 명시된 권고는 개별 사례로 집계하지 않는다.
