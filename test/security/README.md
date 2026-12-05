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
export CODENAME_TEST_K3S=1 CODENAME_TEST_RC_K3S=1 CODENAME_INTEGRATION_RUN_ID="rc$(openssl rand -hex 6)"
export TESTCONTAINERS_RYUK_DISABLED=true GOMAXPROCS=4 GOFLAGS=-p=2
export CN_TEST_GOOSE="$(scripts/ci/install-tool goose)"
export CODENAME_IR0_GATE_ID="cn-rc-ledger-$(date -u +%Y%m%dT%H%M%SZ)-$$"
make test-rc-ledger RC_STRICT=1 RC_EVIDENCE_DIR=/tmp/cn-rc-ledger
```

`CN_TEST_GOOSE`는 내보낸 작업 트리에서도 읽을 수 있는 고정 goose의 절대 경로다. `CODENAME_TEST_BUILDKIT`은 등록한 빌더 여정에 필요하다. `CODENAME_TEST_PRIVATE_REGISTRY`는 별도의 PostgreSQL `TestPostgresSupplyREST/PrivateArtifact`와 개인 레지스트리 시험에 사용한다. 원장 실행기는 이 플래그가 켜졌을 때 `TestPostgresSupplyREST/PrivateArtifact`의 실행 결과와 로그를 비공개 JSON에 넣는다. `CODENAME_TEST_RC_K3S`를 켜면 후보를 내보낸 디렉터리에서 일회용 Gateway 통합 시험도 실행하고 로그와 종료 코드를 같은 JSON에 기록한다. 이 시험에는 `kubectl`, `helm`, `jq`, `openssl` 및 고정 이미지·Helm 차트 접근이 필요하다. 공식 픽스처가 지원하는 로컬 이미지 아카이브를 쓰려면 `CODENAME_K3S_IMAGE_ARCHIVE_DIR`, `CN_TEST_DIND_IMAGE_DIR`, `CN_TEST_DIND_BUILDER_IMAGE_DIR`에 절대 경로를 지정한다. `CODENAME_IR0_GATE_ID`는 Docker·PostgreSQL 랩 라벨이며 `CODENAME_INTEGRATION_RUN_ID`는 K 랩의 `codename.example/test-run` 라벨에 포함된다.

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
`test`는 권고 ID를 하위 시험 이름의 한 요소로 둔다. 등록한 시험은 정상 대조군, 거부 판정, 거부 뒤의 효과를 함께 확인하고 시험 로그에 남긴다.
런타임 셀의 `runtime_boundary`는 D와 K Gateway에서 확인하는 `shared`, CP·공용 코어에서 거부하는 `common`, D 전용 `docker`, K Gateway 전용 `k-gateway` 중 하나다. 등록 태그와 실행 태그가 일치해야 한다. 런타임에는 `integration` 실행이 필요하고 `e2e,integration` 관측의 적용 범위는 공통 경계다. 등록한 하위 시험은 효과를 단언한 뒤 해당 런타임을 붙여 `runtime effect D:` 또는 `runtime effect K Gateway:`로 관측을 남긴다. 집행 경계는 권고 고유 검사(공격 사례와 성공 대조군의 차이를 판정하는 제품 검사)의 위치로 정한다(06:789 다음 줄). 공격 사례는 대조군과 같은 경로·단계로 보내고 공격 속성 하나만 바꾸며, 남의 자원은 피해 조직이나 다른 앱의 실제 ID로 겨눈다. 닫힌 스키마의 미지 필드, 없는 ID, 형식 오류 같은 범용 거부는 근거로 세지 않는다. 공통 경계에서는 실제 런타임 하나에서 거부 뒤 신규 발급과 그 요청의 어댑터 호출이 0인 것도 단언한다. 이 관측은 시험이 잰 값을 담은 `runtime dispatch:` 줄로 남기며, 판정기는 고정 문장을 받지 않는다. CP가 거부하는 셀은 거부 전후의 발급 작업 수 `issued=<수>=<수>`, 제품 실행기를 거치는 셀은 `journal=0 adapter_calls=0 control_calls=<1 이상>`, 에이전트 자기 업그레이드는 `started=0 binary=<digest>=<digest>`이고, 양쪽 값이 같아야 한다. D 효과도 `runtime effect D: state=<sha256>=<sha256>`(거부 전후에 읽은 노드 상태의 digest)이어야 한다. K Gateway 효과는 문장만으로 인정하지 않는다. `runtime effect K Gateway: control=<제품 재시작 작업 ID> signed=<서명 작업 수> refused=<거부 코드> cluster=<전>=<후> work=<전>=<후>` 형식이어야 하고, 클러스터 객체 digest와 작업·서명·영수증 수가 거부 전후로 같아야 한다. 일회용 K Gateway의 일반 통합 시험 로그는 진단에 쓰며, 원장 하위 시험의 제품 발급 증거는 사례별로 필요하다. `CODENAME_TEST_RC_K3S=1`이면 `test/integration/docker`의 `TestGateway*` 사례와 `shared`·`k-gateway` 사례는 후보 바이너리를 `CODENAME_TEST_K3S_PRODUCT=1 test/integration/kubernetes/run.sh isolated gateway` 안에서 실행한다. 최상위 시험마다 프로필을 따로 띄워 (패키지, 태그) 실행 하나가 10분 안에 끝나게 나눈다(06:789). 이 프로필이 일회용 k3s·Gateway·커넥터 네임스페이스를 만들고, 사례는 같은 하위 시험에서 D 효과와 K Gateway 제품 발급·거부 효과를 함께 남긴다. 프로필 출력은 `rc-go-test/*+k-gateway+<최상위 시험>.log`에, 해당 패키지의 `test2json` 이벤트만 같은 이름의 `.json`에 남는다. 프로필 시간 예산은 `R3B_PROFILE_BUDGET`(600초)이며 이 예산이 시험 바이너리 실행도 제한한다. 사례 하나는 제품 재시작 발급 대조군과 최소 쌍을 포함해 약 10초가 걸린다. 이 플래그가 없으면 해당 사례는 건너뜀으로 기록돼 미실행이 된다. `test/integration/routing` 사례(에지 에이전트 로그 spool의 CT-SEC-01)는 `deploy/lab/access/run.sh`가 후보에서 빌드한 에지 에이전트와 Traefik·Pebble을 띄운 뒤 후보 시험 바이너리를 `CN_R5B_PREBUILT_TEST`로 실행하고, 600초 안에 끝나야 한다.
`test/integration/agentupgrade`의 UP-F-02 셀은 출시 빌드 에이전트가 일회용 systemd 컨테이너에서 자기 `codename-agent upgrade`로 N→N+1 전환을 검증·설치·재시작하는 여정이다(rulings/agent-upgrade-keyless-cell.md). `CODENAME_TEST_AGENT_UPGRADE_CANDIDATE`(N)와 `CODENAME_TEST_AGENT_UPGRADE_NEXT`(N+1)는 `scripts/release/local-candidate.sh <커밋 SHA>` 출력 디렉터리다. 이 스크립트는 그 커밋을 `git archive`로 빌드하고 `SOURCE_COMMIT`·`BOM.tsv`·바이너리를 나열한 `SHA256SUMS`에 서명한다. 여정은 `BOM.tsv`의 에이전트 digest와 같은 바이너리만 받는다. 원장이 `CODENAME_TEST_RC_CANDIDATE_SHA`로 후보를 지정하면 N의 `SHA256SUMS`가 `CODENAME_TEST_RC_CANDIDATE_PUBLIC_KEY`(번들 밖에서 받은 후보 서명 공개 키)로 오프라인 검증돼야 하고, `SOURCE_COMMIT`·`BOM.tsv`·에이전트가 그 목록의 digest와 같아야 하며, `SOURCE_COMMIT`이 후보 SHA여야 한다. 키가 없거나 하나라도 다르면 여정이 실패한다. 여정은 `release bundle: source=<SHA>` 줄을 남기고, 판정기는 이 값이 후보 SHA가 아니면 부분 관측으로 둔다. `CODENAME_TEST_COSIGN`은 고정 cosign(`scripts/ci/install-tool cosign`)이다. 신뢰 앵커(TUF root, Fulcio·CT·Rekor 공개 키, trusted root)는 실행마다 새로 만들어 그 호스트의 설치 설정에만 쓰고, 이름은 `.test` 아래에 둔다. 제품 코드·플래그·빌드에는 시험 앵커가 없다. `scripts/ci/check`의 preflight는 `tools/quality/release-anchors.py`로 배포 설정 예시와 패키징 입력의 `keyless`가 D-058 발급자와 `release.yml` 신원을 쓰고 `.test` 이름·실험 표식·고정 digest 밖 trusted root가 없는지 확인한다. 공개 Sigstore 서명과 공개 TUF 채널의 출시 서명 대조는 **공개 서명 대기 · 미실행**이며, 공개 앵커의 argv 근거는 `TestUPF09RealCosign`이 대신한다. 셀은 `classification`·`assertions`·`anchors`로 분류와 단언, 실험 앵커 기록 위치를 적을 수 있고, 이 값들은 비어 있으면 등록 오류다.
권고가 요구하는 관측 중 일부만 확인하는 시험은 `partial`에 빠진 관측을 적는다. 이 시험은 `partial` 결과로 따로 세며 통과로 집계하지 않는다. 사유가 비었거나 문자열이 아닌 `partial`은 등록 오류로 거부한다.
`test/security/rc/` 아래 파일과 `RELEASE`는 시험 변경 게이트가 보호한다. 바꾸려면 `Test-Change-Reason` 트레일러가 필요하다. 게이트는 `cases.json`의 `partial` 삭제를 `부분 관측 표시 삭제`로, `cells.tsv`의 셀 배정 감소를 `셀 배정 축소`로 따로 표시한다.
보호 경로와 그 상위 디렉터리가 기준이나 후보에서 심링크이거나, 변경으로 심링크가 되거나 심링크에서 바뀌면 게이트는 사유와 관계없이 실패한다.
시험의 후보 digest는 후보 커밋에서 빌드한 시험 바이너리의 SHA-256이다.
공통 시험군 이름만 명시된 권고는 개별 사례로 집계하지 않는다.
`python3 -I test/security/rc/test_evidence.py`는 위조 기록, 커밋되지 않은 시험, 실패·건너뜀·관측 누락·부분 관측과 빈 부분 관측 사유, 보안 게이트 실패, 지원하지 않는 출시 버전과 실패한 재실행의 이전 결과, 결과 이동·정리 중단 뒤 로그 없는 보고서, 출시 버전 파일 누락·오류와 후보보다 낮은 지정 버전, 작업 트리에서만 바꾼 원장 입력·출시 버전 파일, 셀 배정 오류와 배정 규칙 위반, 심링크로 옮긴 원장 입력·출시 버전 파일·원장 디렉터리, `.gitattributes`로 달라진 내보내기, 심링크로 둔 등록 시험을 검사한다.
