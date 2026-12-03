# 보안 부정 시험

저장소 루트에서 `./test/security/run`을 실행한다.

| 요구 사항 | 시험 | 거부 관측 |
| --- | --- | --- |
| SEC-REQ-010·011 | egress | 허용 범위 이탈, 사설·메타데이터 주소, DNS 재해석, 리다이렉트, 응답 한도 위반을 거부한다. |
| SEC-REQ-001·027 | argv | 셸·스크립트·비허용 옵션·환경을 차단하고 실행 시간과 입출력 한도를 적용한다. |
| SEC-REQ-009 | 로그 | 카나리, 인증 값, 터미널 제어 문자가 JSON 로그에 나타나지 않는다. |

### 출시 후보 권고 원장

`make test-rc-ledger`는 `test/security/rc/advisories.tsv`의 Critical 권고 96건을 고정 SHA-256으로 확인한다.
검사기는 `git rev-parse HEAD`와 `git status --porcelain`으로 후보 커밋과 작업 트리를 직접 확인한다.
후보 커밋을 `git archive`로 내보내 등록된 Go 시험을 패키지별 바이너리로 빌드해 실행하고, `test2json` 이벤트를 `rc-go-test/`에 남긴다.
증거 디렉터리에 미리 있던 실행 기록과 로그는 판정에 쓰지 않는다.
`RC_EVIDENCE_DIR`에 `rc-security.json`과 공개용 최소 증거 `rc-security-public.json`(권고 ID·원인 클래스·시험 ID·결과·출시 버전)을 작성한다.
`RC_STRICT=1`이면 미등록·미실행·실패 또는 작업 트리 변경이 하나라도 있을 때 사유를 출력하고 종료 코드 1을 반환한다.
`RC_RELEASE`(기본 `v0.1`)까지의 셀만 필수로 판정한다. 그 뒤 버전의 셀은 `후속 버전(미출시) 셀`로 따로 세며 통과로 집계하지 않는다.

`cases.json`은 권고 ID를 키로 쓴다. 각 항목에는 `suite`, `cell`, `required_scope`, 정확한 Go `package`와 `test`가 필요하다.
`cell`은 원장의 필수 셀 문자열을 쉼표와 중점으로 나눈 항목이며, 버전이 없는 항목은 앞 항목의 버전을 잇는다(`v0.1 CP·런타임` → `v0.1 CP`, `v0.1 런타임`).
`test`는 권고 ID를 하위 시험 이름의 한 요소로 둔다. 등록한 시험은 정상 대조군, 거부 판정, 효과 0을 함께 검증하고 직접 관측을 시험 로그로 남긴다.
시험의 후보 digest는 후보 커밋에서 빌드한 시험 바이너리의 SHA-256이다.
공통 시험군 이름만 명시된 권고는 개별 사례로 집계하지 않는다.
`python3 -I test/security/rc/test_evidence.py`는 위조 기록, 커밋되지 않은 시험, 실패·건너뜀·관측 누락이 통과로 집계되지 않는지 확인한다.
