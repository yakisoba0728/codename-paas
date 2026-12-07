# v0.1 E2E 역할 여정과 참조 VM 증거

기준 후보는 `508c2ec12143a7c1734b8bb107209e01cd2752b2`다. 당시 RC `47634977357`의 `ir6-e2e` 산출물 `scenario-status.tsv`에서 아래 20개 행의 건너뜀 사유를 확인했다. 합격선은 정본 `06-quality-release.md` §6.1과 D-019·034·056·065의 보강을 적용한다. 원장 셀과 구성 요소 점검은 해당 단언의 근거로 인용한다.

## RC에서 건너뛴 20개

표의 `역할·세션`은 당시 E2E 실행기가 출시 `worker`, `gateway`, `signer`와 에이전트 세션을 함께 띄우지 않았다는 뜻이다. 로컬 결과는 아래의 개별 실행 증거에 연결한다.

| 시나리오 | RC 건너뜀 사유 | 여정에 필요한 실행·관측 | 이번 결과 |
|---|---|---|---|
| E2E-01 새 VM 설치 | IR-6 D 새 VM 설치 명령·비소유 자원 대조, 참조 VM | 새 VM에서 설치와 로컬 승인, 고유 키와 재실행 전후 인벤토리 및 시간 | 건너뜀 · 기존 증거 매핑 |
| E2E-02 노드 등록 | 역할·세션 | 대상 결속, 토큰 동시 소비, 지문 승인, mTLS 체크포인트와 인증서 수명 | 통과 |
| E2E-03 Git·CI 배포 | 역할·세션 | 서명한 웹훅, 승인 저장소·SHA와 실행 digest 결속, 중복 이벤트의 승인 작업 1건 | 통과 |
| E2E-04 OCI·HTTPS·WebSocket | 역할·세션, D ACME·K cert-manager 실제 발급 | 승인 OCI, 제품 라우트의 세대·검증 TLS 체인·WSS, 양쪽 인증서 발급 | 통과 · Docker 에지의 Pebble ACME 발급과 격리 k3s Gateway의 cert-manager 발급 인증서로 제품 라우트 HTTPS·WSS (2026-12-08) |
| E2E-05 Docker 장애 복구 | 역할·세션 | 두 실행 호스트 및 별도 에지, D-034 15·30초, 결손과 수동 재배치 | 통과 · 2복제본 배포, 장애 제외 6.29초·안정 응답 6.30초, 결손 표시, 복귀 · 수동 재배치 단언은 v0.8(F-PLC-008, D-012 해석 2026-12-07) |
| E2E-06 빌더·레지스트리 | 역할·세션 | 전용 빌더, 외부 OCI 레지스트리, 별도 실행 에이전트, GC 보호·응답 유실·재수집 | 실패 · 실제 Git 빌드·전용 빌더 분리 통과, GC 이력 준비용 배포가 `EnsureRevision` 이후 종료 |
| E2E-09 반복 롤아웃 | 역할·세션 | 20 RPS HTTPS, 실제 준비·드레인, 실패 롤아웃과 롤백, QR-04·05 원시 요청 | 통과 · 20 RPS × 10회 전환 오류 0, 실패 후보 정리 뒤 서빙 워크로드 1개, QR-05 롤백 p95 21.52초(표본 10) |
| E2E-10 시크릿 변경·삭제 | 역할·세션, IR-6 D 업그레이드 도구 | 실제 값 바인딩과 교체·폐기, 컨테이너 검사, 재시작·업그레이드, 카나리 0건 | 실패 · 바인딩 뒤 배포가 `Queued`에서 `E-PLATFORM-001` 재시도 |
| E2E-11 D/K 혼합 배포 | 역할·세션 | 동일 CP의 한 계획에 D/K 두 배치, 독립 계획 `409 E-RES-002`, 단절 중 같은 CP 다른 앱의 진전 | 통과 |
| E2E-13 CP 백업·복원 | IR-5 E 새 VM 복구·재신뢰 조립, 참조 VM | 암호화 백업을 새 VM에 복원, RPO·RTO, 키 회전·재신뢰·재승인 | 건너뜀 · 기존 증거 매핑 |
| E2E-14 서버 해체·폐기 | 역할·세션 | 온라인 60초 내 서명·세션 차단, 승인 범위, 메타데이터와 노드 자원 관측 | 통과 |
| E2E-15 동시 배포·재연결·로그 | 역할·세션 | 한 조직이 단절된 동안 다른 조직 배포, 취소·임대 회수·재개 및 로그 상한 | 건너뜀 · 판정 `e2e15-cancel-logs` 1~7·10단계 통과(임대·서명 뒤 취소 `Held(result-unknown)`, 재연결 저널 머리, 다른 관리자 승인 `skip` 해제, `Cancelled`, 재개 배포 `Succeeded`). 로그 8·9단계는 R-1 미구현 |
| E2E-16 제거 보존 | IR-6 D 호스트 제거·재설치 명령 | 적격 설치를 제거·재설치한 실제 호스트의 소유·비소유 인벤토리 대조 | 건너뜀 · 기존 증거 매핑 |
| E2E-17 로컬 진단 | IR-6 A·D 진단 명령 및 정제된 운영 번들 | 정상 상태와 합성 장애에서 오류 코드·복구 안내·정제 번들 대조 | 건너뜀 · 기존 증거 매핑 |
| E2E-18 업그레이드·복귀 | IR-6 D 서명된 이전 공개판·후보 및 업그레이드 도구, 참조 VM | 전체 설치의 호환 복귀·재개, QR-08과 §7 불변식, 에이전트 혼합 버전 | 건너뜀 · 기존 증거 매핑 |
| E2E-19 오래된 백업 DR | IR-5 E 런타임 재신뢰·폐기 보존 조립, 참조 VM | 폐기 직전 백업으로 복원 뒤 구 CP·토큰·시크릿·터널 키에 의한 새 권한 0건 | 건너뜀 · 기존 증거 매핑 |
| E2E-20 기존 Docker·k3s 공존 | IR-6 D 적격 설치와 호스트 인벤토리 대조, 참조 VM | 기존 워크로드·네트워크·멤버십의 전후 대조, 충돌 시 변경 전 차단 | 건너뜀 · 기존 증거 매핑 |
| E2E-22 export·import | IR-5 E 자체 export/import 조립 | 서로 다른 지원 PostgreSQL 설치, 승인 경로에 따른 내용·오류 대조 | 건너뜀 · 기존 증거 매핑 |
| E2E-23 만료 인증서 복귀 | 역할·세션 | 만료 인증서와 종전 노드 ID, 운영자 지문 승인, 구세대·폐기·격리 거부 | 통과 |
| E2E-29 evaluation 1 GiB | 역할·세션, 참조 VM | 실제 1 GiB VM과 독립 관측기, 사전 준비 OCI HTTPS, 효과 전에 빌드 거부 및 2 GiB 표기 | 미판정 · 하네스를 VM 안에 둔 2026-12-08 실행 2회는 판정 무효(설계 판정 e2e29-vm). VM 안 `deploy/roles` 단일 호스트 설치 드라이버(`scripts/dev/e2e29-install-guest`)까지 동작, VM 밖 시험 드라이버와 VM 네트워크 경로 HTTPS 관측 대기 |

## 구현 범위 밖 8개의 기존 증거

`RC`는 `47634977357`의 `e2e-results.json`이고, `VM 보고서`는 `review/final/d035-vm/REPORT.md`다. 셀 등록은 [`cases.json`](../security/rc/cases.json)에서 시나리오 ID를 기준으로 셌다. UP-F-02는 자체 이름으로 등록된 별도 셀이다.

| 시나리오 | 원장·제품 시험에서 확인한 범위 | VM 보고서 및 남은 여정 |
|---|---|---|
| E2E-01 | v0.1 CP 셀 4개. RC `boot`, `install-preflight`, `postgres`, `identity`, `api-process`, `e2e-25` 통과. 기존 호스트 사전 확인, 초기 관리자 일회 승인과 로컬 경계를 관측했다. | 보고서 259–262행에서 로컬 cosign 후보를 설치한 CP·빌더 VM의 바이너리 해시를 확인했다. 새 VM의 프로필별 시간·기본 비공개·고유 키·동일 호스트 재실행과 비소유 자원 측정이 남았다. |
| E2E-13 | CP·런타임 등록 셀 24개. RC `backup-postgres`, `backup-recovery` 통과. [`prepareBackups`](backup_runtime_test.go#L35)의 실제 백업·검증과 [`TestPostgresBackupRestore`](../integration/backup/postgres_test.go#L32), [`TestRestoreCLIProcess`](../integration/backup/restore_cli_test.go#L133)로 저장소·복원 실행·권한 경계를 확인한다. | 보고서 43행에서 정식 복원·복구 SLO를 미실행으로 기록했다. 새 VM에서 복구 키트로 기존 키 및 회전 전 키의 봉인 값을 읽고, 검토 표시·현재 세대 서명·운영자 재승인·RPO/RTO를 같은 실행에서 기록해야 한다. |
| E2E-16 | 전용 원장 셀 0개. RC `docker` 통과. [`TestStackCleanupKeepsToItsRun`](cleanup_test.go#L23)은 실행별 라벨을 가진 픽스처 자원과 다른 실행의 컨테이너를 구분한다. | 보고서 314–320행은 랩 자원 정리 근거다. 제품 제거·재설치 명령을 돌린 실제 호스트의 비소유 앱, 네트워크, 볼륨 비교가 남았다. |
| E2E-17 | 전용 원장 셀 0개. RC `boot`, `management` 통과. [`TestStatusUsesLocalSocket`](../../internal/cp/bootstrap/status_test.go#L17)과 `TestStatusRoutesSecretKeyChecks`는 로컬 상태 소켓 및 키 진단 분기를 확인한다. | 보고서의 원인 분석 로그에는 개별 증상이 있다. 로컬 지원 번들 생산, 정상·합성 장애의 오류 코드와 안내 비교, 번들 정제 검사가 남았다. |
| E2E-18 | 전용 E2E 셀 0개. RC `upgrade-rehearsal`, `upgrade-frozen-journey`, `upgrade-queue-dind` 통과. [`TestE2E18FrozenReleaseJourney`](../../internal/cp/local/upgrade/journey_test.go#L131), [`TestUPF11SigkillRecovery`](../../internal/cp/local/upgrade/host_test.go#L1049), [`TestUPINV06UpgradeRetainsAcceptedWork`](../integration/queue/upgrade_test.go)는 동결 산출물, 중단 재개, 접수 작업 보존을 다룬다. | 보고서 110·159행의 UP-F-02 T5는 에이전트 업데이트 VM 증거다. 서명된 이전판·후보로 전체 CP를 전환하고 혼합 에이전트 버전으로 QR-08 및 §7을 재는 실행이 남았다. |
| E2E-19 | 전용 원장 셀 0개. RC `backup-postgres`, `backup-recovery` 통과. [`TestRecoveryFencesOldGenerationAfterCheckpointReplay`](../../internal/domain/recovery/restore_test.go#L112), [`TestRecoveryStagedExecution`](../integration/backup/execution_test.go#L36), [`TestCheckpointRecoveryRevocationPermissions`](../integration/backup/revocation_test.go#L26)에서 재생·세대 울타리·폐기 권한을 본다. | 보고서 43행의 정식 복원은 미실행이다. 오래된 백업을 새 VM에서 복원하고 종전 CP·관리 토큰·시크릿·터널 키의 승인·연결·외부 효과가 0건인지 함께 확인해야 한다. |
| E2E-20 | 전용 원장 셀 0개. RC `docker`, `k3s-namespace` 통과. [`TestDinD`](../integration/docker/docker_test.go#L33)와 [`TestConnectorNamespaceRBACOnK3s`](../integration/kubernetes/namespace_rbac_test.go#L30)는 격리 런타임과 제한 RBAC을 확인한다. | 보고서 104–105행에 별도 k3s VM의 경로와 부적격 설치 차단이 있다. 기존 호스트에서 성공한 적격 설치와 기존 인벤토리·멤버십을 대조한 기록이 남았다. |
| E2E-22 | 전용 원장 셀 0개, RC 전용 점검 0개. [`checkEnvironmentSpecs`](../integration/postgres/api_edge_test.go#L143)와 `checkSpecInventoryApply`, [`TestSurfaceParity`](../integration/postgres/api_surface_parity_test.go#L92)는 자기 범위 export·스키마 검증·diff·apply와 표면 오류를 다룬다. | VM 보고서에 해당 실행이 없다. 두 독립 PostgreSQL 설치에서 합성 선언을 내보내고, 참조 매핑 및 대상 정책에 따라 가져온 뒤 내용과 오류를 대조해야 한다. |

## 로컬 실행과 제품 확인 사항

하네스는 출시 스택의 격리 네임스페이스와 고정 이미지를 재사용한다. `run.py`가 빌드한 세 실행 파일의 SHA-256을 역할 픽스처가 확인한다. GitHub와 OCI의 시험 피어는 일회용이며, Docker 라우트의 독립 요청은 호스트 루프백에서 TLS 체인과 호스트를 검증한다. 라우트용 호스트 예약은 통제된 DB 픽스처로 준비하고, 이후 배치·라우트 발행과 데이터 경로는 출시 역할로 실행한다. 참조 VM의 외부 네트워크 관측은 별도 전제다.

GitHub 웹훅은 로컬 설치 프로필에서 기존 공개 수신 핸들러를 루프백에 연결한 시험 피어를 쓴다. 발급·승인과 런타임은 출시 역할이 처리한다. E2E-23은 만료 대기를 줄이기 위해 일회용 랩 CA로 동일한 일련번호의 만료 인증서를 만들어 만료 입력으로 제공한다. 복귀 승인 후 새 인증서 발급과 mTLS 세션은 출시 경로에서 확인한다.

- E2E-04. 두 런타임을 한 시나리오로 판정한다. **Docker**([`TestE2E04`](role_edge_test.go))는 스택 루프백 주소에 Pebble과 챌린지 DNS를 띄우고, 에지 Traefik에 에지 세션이 이름 붙인 ACME 리졸버를 준다. 사전 발행 인증서는 없다. 제품이 릴리스로 라우트를 발행하면 Traefik이 HTTP-01로 첫 인증서를 주문한다. 에지 에이전트의 TLS 탐침은 Pebble 루트만 신뢰한다. 여정은 서명된 `ApplyRoute`의 `Completed` 영수증과 API 세대를 확인한다. 이어 응답 체인이 Pebble 루트로 검증되고 랩 CA로는 검증되지 않는지, Pebble 관리 API가 그 일련번호를 `Valid`로 보고하는지, Traefik ACME 저장소의 같은 호스트 인증서가 응답 인증서와 같은지 본다. 그다음 HTTPS 200과 WSS 에코를 확인한다([발급 단언](role_acme_test.go)). 마지막으로 제품 상태의 만료가 응답 leaf와 같음을 본다. 라우트 API의 `status.certificateExpiresAt`이 응답 leaf의 `NotAfter`가 될 때까지 기다리며, 원천은 에지 에이전트의 검증된 TLS 탐침뿐이다. **Kubernetes**는 격리 Gateway 프로필의 [`TestK3sProductRollout`](../integration/docker/k3s_product_test.go)이다. 제품 라우트 계획·적용으로 HTTPRoute를 만든다. 그 Gateway가 응답한 인증서가 cert-manager가 `r3b-tls` Certificate에 써 둔 Secret, 그리고 승인·Ready인 CertificateRequest 1건의 인증서와 같은지 확인한다. 이어 같은 TLS 리스너로 서빙 Pod에 WSS 에코를 확인한다([발급 단언](../integration/docker/k3s_route_certificate_product_test.go)). K 커넥터의 Host/SNI 탐침도 검증한 leaf를 관측에 싣지만, 제품 상태의 만료가 응답 leaf와 같은지의 K 여정 단언은 아직 없다. K 인증서의 Issuer·Certificate는 운영자 몫으로 프로필이 만든다. 제품은 Certificate를 만들지 않고, 커넥터는 리스너가 그 Secret을 참조하는지와 cert-manager API만 검증한다.
- E2E-05. 비어 있는 Docker 배치는 첫 배포에서 모든 복제본 슬롯을 서로 다른 실행 호스트에 한 번에 예약한다. 슬롯마다 준비·검증·전환·배수 네 단계를 따로 승인·서명하고, 슬롯의 전환은 에지가 마지막으로 완료한 라우트 작업에서 다른 활성 슬롯의 백엔드를 이어받는다. 3회차 실행에서 노드 일시 정지 후 6.29초에 제외, 6.30초에 안정 응답을 관측했다. `Assignment`의 `Ready` 조건은 `EdgeExcluded`와 "edge serves 1 of 2 desired replicas"를 보였고, 살아남은 노드에 슬롯을 다시 채우지 않았다. 복귀 뒤 두 슬롯이 다시 `EdgeServing`이 되었다. 수동 재배치 단언은 v0.8(F-PLC-008, D-012 해석 2026-12-07)이므로 v0.1 판정은 통과다. `ResolveRelocation`·`DockerRelocation`은 제품 표면에 열지 않는다. 1·2회차 실패는 서명자에 열 권한이 없는 `servers.isolation_degraded` 조건 때문이었고 조건을 뺐다.
- E2E-06. 전용 빌더의 승인 Git digest가 별도 실행 노드에서 확인됐다. 같은 스택에서 등록한 GC 이력용 첫 OCI 릴리스는 `EnsureRevision`의 `Completed` 영수증 뒤 후속 단계 없이 `Failed`로 끝났다. 원인은 ready 보고 주기 결함이었고 수정했다. 그 실패에는 후보의 미준비 서명 보고가 없었으므로 `failureClass`가 비고 `problem`이 없는 응답이 맞다(판정 `e2e06-manifest-problem` R-1·R-2). 준비 마감 창 안에 후보에 결속된 미준비 서명 보고가 있으면 `user_health`로 분류하고, 실패 후보 정리 뒤에도 유지한다. 단위 `TestFailedCandidateHealthNeedsItsOwnUnreadyReport`·`TestWorkloadEvidenceAcceptsAnUnreadyDockerCandidate`, REST `TestOperationUserHealthFailureHasNoProblem`, Docker 통합 `TestR4ProductDiscardsFailedCandidate`(미준비 보고 1건 이상, 정리 뒤 `user_health`)가 통과했다. 삭제·재수집 단언은 도달하지 못했다. 기존 [`TestRegistryGCDeletesOnlyUnprotectedManifest`](../integration/supply/registry_gc_test.go#L29)는 레지스트리와 DB의 수집 경계를 다룬다.
- E2E-09. `e2e-09-traffic.json`에 전체 14,152개 요청, 롤아웃 30건(최초 배포 1회, 정방향 전환 10회, 안정 리비전 재배포 9회, 롤백 10회)의 준비 증거·이전 리비전 종료 영수증, 롤백 표본 10개를 기록했다. 포트를 열지 않은 후보는 준비 창이 끝난 뒤 같은 실행의 Drain 단계에서 서명된 `RetireRevision`으로 정리되고 `Failed`로 끝났다. 정리 뒤 Docker에는 서빙 리비전의 워크로드 1개만 남았다(판정 `e2e09-failed-candidate-retire` R-1·R-2·R-4). QR-05 롤백 p95는 nearest-rank 21.52초다.
- E2E-10. 시크릿 없는 같은 앱의 OCI 배포는 완료됐다. `planSecretSet`, `planSecretBind`가 성공한 뒤 새 승인 OCI 릴리스는 `Queued`에서 `E-PLATFORM-001`을 반복했고 에이전트 영수증은 0건이었다. [`deployment_secrets.go`](../../internal/adapters/postgres/deployment_secrets.go#L23)의 바인딩 해석·공급 리비전 고정과 [`product_rollout.go`](../../internal/cp/bootstrap/product_rollout.go#L157)의 내역을 확인할 지점으로 남겼다. 런타임 시크릿 바인딩을 처리하거나, 미지원 조합을 승인 전에 설명 가능한 오류로 반환해야 한다. 삭제·재시작·업그레이드 관측은 이 지점 뒤에 남았다.
- E2E-11. 첫 격리 클러스터에서 혼합 배포와 독립 계획 거부를 확인했다. 두 번째 격리 클러스터에서 등록·검증한 K 커넥터를 끊고 그 CP의 다른 Docker 앱이 새 digest로 전진하는지 확인했다. 두 실행의 클러스터·CP는 각각 일회용이다.
- E2E-15. 첫 실행에서 두 조직 배포, `409 E-RES-002` 경합 거부, 단절 조직의 취소와 다른 조직의 진전이 관측됐다. 재연결 뒤 새 배포는 `Queued`에서 `E-WORK-001`을 반복했고 영수증은 0건이었다. 새 세션 ID 판정을 강화한 재실행은 `409 E-PLAN-003`으로 일찍 실패했다.
  - RC 47750364713의 `E-PLAN-003`(N10)은 경합 계획이 아니라 그다음 줄인 취소 계획의 적용에서 났다. 그 실행의 `role_deploy_test.go:281`이 취소 `planApply`이고, 280행 경합 거부는 통과했다.
  - 원인은 하네스 경합이다. 취소 검토 지문은 대상 작업의 단계와 `started`를 담는다([`reviewCancellation`](../../internal/adapters/postgres/hierarchy_actions.go#L203), [`LockHierarchyCancelTarget`](../../db/queries/hierarchy_actions.sql#L51)). 로컬 진단 실행(2026-12-08 02:21 KST)에서 릴리스 수락 뒤 약 0.5초 만에 worker가 step 0을 attempt 1로 임대했다(만료 약 30초). 계획을 이 전에 만들면 적용 시 지문이 달라 `E-PLAN-003`이 된다. 이는 계약대로의 거부다.
  - 같은 진단 실행에서 임대 뒤에 취소하자 적용은 됐지만 작업은 `Cancelled`가 아니라 `Held(result-unknown)`으로 끝났다. 단절된 노드에 서명한 봉투의 결과를 확정할 수 없기 때문이며, 정본 02 §Operation 예외와 06 CH-22(D-055 보강)와 같다. 첫 실행의 `Cancelled`는 임대 전에 취소가 들어간 경우다.
  - 판정 `e2e15-cancel-logs`(정본 보강 2026-12-08)에 따라 여정을 바꿨다. 하네스는 대상 작업의 `started`(시도 1 이상의 단계 또는 릴리스 명령 실행)와 서명 봉투를 확인한 뒤 취소를 계획하고, `E-PLAN-003` 재시도 루프는 두지 않는다(R-3). 서명 전에는 dispatch가 `E-PLATFORM-001`로 다시 시도되는 동안 취소가 들어가 바로 `Cancelled`가 되는 갈래가 관측돼, 서명 확인을 조건에 넣었다.
  - 1~7·10단계(R-4)가 로컬에서 통과했다. 보류 중 새 배포 `409 E-RES-002`, 다시 취소 계획 거부, 다른 조직 배포 `Succeeded`, 재연결 뒤 새 세션과 저널 머리 기록, `Held` 유지, 다른 관리자의 MFA 승인과 작성자의 `approvalRef`·MFA 적용으로 `skip`, 대상 `Cancelled`와 엔진 불변, 같은 앱의 재개 배포 `Succeeded`, 작업 스트림의 `Held`·`Cancelled`다. 재연결 뒤 `E-WORK-001`은 재현되지 않았고 두 작업의 큐 오류에서 0건을 단언한다.
  - 이 과정에서 제품 결함 하나를 고쳤다. `planResolveHeldOperation`의 201 응답에 `ETag`가 없어 승인·적용의 `If-Match`가 비고 `400 E-REQ-001`이 났다. 다른 계획 생성처럼 [`PlanResponse`](../../internal/cp/rest/release/plans.go#L216)로 만든다.
  - 8·9단계(실제 앱 로그의 순서와 스풀 상한 `gap`)는 판정 R-1의 Docker 워크로드 로그 수집이 제품에 없어 연결하지 못했다. 시험은 마지막에 그 사유로 건너뛴다.
- E2E-29. `init --isolation evaluation` 설치에서 미리 준비한 OCI가 HTTPS 200을 반환했다. Git 트리거가 먼저 작업을 만들었고, 그 작업을 취소한 뒤 수동 계획도 HTTP 201, 적용은 HTTP 202였다. 빌드 작업 수가 1개에서 2개로 늘었고 `RunBuild` 발급은 0건이었다. [`planAppDeploy`](../../internal/cp/rest/releases.go#L27)와 [`AdmitGitHubBuildHead`](../../internal/adapters/postgres/github_lookup.go#L47) 두 진입점이 `evaluation` 빌드를 접수 전에 차단하고 2 GiB 요건을 안내해야 한다. 1 GiB 참조 VM과 독립 외부 관측기는 아직 연결되지 않았다.
- E2E-29 1 GiB VM(2026-12-08, 로컬 증거·RC 밖). 제품의 두 진입점은 이제 `evaluation` 빌드를 계획 전에 `422 E-RUN-002`와 2 GiB 안내로 거부한다. [`scripts/dev/e2e29-vm`](../../scripts/dev/e2e29-vm)이 1024 MiB KVM VM(MemTotal 961 MiB, 스왑 0)을 띄우고, 로컬 서명 후보(`fb4af0e8`, VM 안에서 `verify-local-candidate.sh` 검증, BOM 해시 일치)를 `CN_TEST_VM_BINARY_DIR`로 넘겨 VM 안에서 `TestE2E29`를 실행했다. 시험은 `CN_TEST_E2E29_OBSERVER`의 인계 디렉터리에 단언 대상을 쓰고, 호스트의 [`scripts/dev/e2e29-observe`](../../scripts/dev/e2e29-observe)가 자기 SSH 포워드와 픽스처 CA로 같은 요청을 보내 판정을 돌려준다. 빌드 거부는 VM 안 단언과 외부 관측기 모두 통과했고 효과(계획·작업·`RunBuild` 의도)는 0건으로 유지됐다. 사전 준비 OCI 배포는 두 번 모두 실패했다. 1차는 R6 랩의 DinD 이미지 미적재와 API 연결 `EOF`, 2차는 MemAvailable 15 MiB에서 작업 조회 시간 초과였다. 커널 OOM 기록은 두 번 모두 0건이다. 최저 시점의 상주 메모리는 CP 네 역할 합 약 64 MiB, 픽스처 PostgreSQL 약 300 MiB, VM 안 시험 프로세스 117 MiB, DinD 노드 dockerd 3개 약 85 MiB, 랩 레지스트리 53 MiB였다. 하네스가 노드를 DinD로 흉내 내고 시험 프로세스와 랩 레지스트리를 같은 VM에 두므로, 이 두 실행은 판정에 쓰지 않는다(설계 판정 e2e29-vm: 하네스는 VM 밖, DinD 노드 흉내 금지). 이후 `scripts/dev/e2e29-install-guest`가 같은 후보로 VM 안에 `deploy/roles` 절차의 단일 호스트 설치를 끝까지 수행했다(네 역할 active, 번들 PostgreSQL 18.7 기본 설정).

### CI에서 실행할 때

RC 6의 `ir6-e2e-roles`는 기존 원장을 실행하는 `ir6-e2e`와 병렬로 실행된다. 전용 빌더의 고정 이미지, E2E-04의 `pebble`·`pebble-challtestsrv` 고정 이미지(`scripts/ci/prepare-runner rc-images`), `CODENAME_E2E_K3S_ROUTES=1`의 격리 k3s(cert-manager 포함)를 준비한다. 잡 출력은 필수 목록과 증거 수집 대상의 제외 사유를 표시한다. `ci-job-ir6-e2e-roles-<run id>` 아티팩트의 `e2e-results.json`과 `scenario-status.tsv`에 각 여정의 실제 판정이 남는다.

**잡 통과에 필요한 여정**은 E2E-02·03·04·05·06·09·10·11·14·23이다. 각각 기존 시나리오 판정에서 `passed`여야 한다. E2E-10은 폐기 뒤 앱을 재시작하고 로컬 서명 후보로 에이전트를 업그레이드한 다음 시크릿이 제거된 리비전과 카나리 비노출을 확인한다. [여정 단언](role_deploy_test.go#L129) · [업그레이드 적용과 새 세션 검증](role_secret_upgrade_test.go#L89)

**증거 수집 여정**도 같은 잡에서 실행한다. 각 시나리오의 `skipped`, `partial`, `failed` 판정은 그대로 기록하며 잡 통과 요건에서 제외한다.

| 여정 | 남은 전제 |
|---|---|
| E2E-15 | 판정 `e2e15-cancel-logs` R-1·R-2: Docker 워크로드 로그 수집과 그 시험. 연결되면 8·9단계(로그 순서·스풀 상한 `gap`) 단언을 넣고 `t.Skip`을 지운다 |
| E2E-29 | RC 증거는 CI 잡이 아니라 같은 로컬 서명 후보로 다시 실행할 수 있는 로컬 KVM 절차와 실행 기록(설계 판정 e2e29-vm). VM 밖 시험 드라이버, VM 네트워크 경로 HTTPS 관측, OCI 배포 경로 설정의 출하 기본값 판정이 남음 |

### 실행 증거

작업 시작은 2026-12-07 01:32:52 KST, 마지막 랩 종료는 02:39:24 KST로 실제 경과는 1시간 6분 32초다. 역할 여정 12개는 통과 5개, 실패 6개, 건너뜀 1개였다. 참조 VM·미조립 범위의 8개는 기존 증거를 매핑했다.

랩마다 `scripts/dev/preflight-heavy`에서 Docker 주소 할당을 확인한 뒤 `scripts/dev/heavy --weight 3`으로 실행했다. 시나리오별 초는 Go 시험 이벤트의 실제 경과 시간이다. E2E-11은 두 k3s 프로필의 준비와 정리를 포함한 `date` 실측이다. `/tmp`의 실행 증거에는 바이너리 해시, 시험 이벤트와 시나리오 판정, 실행 라벨별 정리 결과가 있다. 변경 중 실행했으므로 해당 `e2e-results.json`은 실행 당시의 기준 SHA와 `dirty` 상태를 기록한다.

| 시나리오 | 로컬 경과 | 증거 디렉터리 (`/tmp/` 아래) |
|---|---:|---|
| E2E-02 | 61.40초 | `cn-role-verify-basics.601X4Dza` |
| E2E-03 | 283.09초 | `cn-role-verify-basics.601X4Dza` |
| E2E-04 | 120.57초 | `cn-role-verify-routes.OLiE0VmC` |
| E2E-05 | 230.63초 | `claude-1000/…/scratchpad/e2e05-run3` (03:48:57–03:53:33 KST) |
| E2E-06 | 437.72초 | `cn-role-verify-gc.cwKZJ2KQ` |
| E2E-09 | 845.67초 | `claude-1000/…/scratchpad/e2e09-run2` (04:46:16–05:00:53 KST) |
| E2E-10 | 268.23초 | `cn-role-verify-runtime.vOqsCoNJ` |
| E2E-11 | 564초 | `cn-role-mixed-digest.XNOwiS2D` |
| E2E-14 | 144.36초 | `cn-role-verify-basics.601X4Dza` |
| E2E-15 | 315.39초 및 재실행 103.11초 | `cn-role-verify-runtime.vOqsCoNJ`, `cn-role-concurrency-final.B16hRxfA` |
| E2E-23 | 150.64초 | `cn-role-verify-basics.601X4Dza` |
| E2E-29 | 299.81초 | `cn-role-evaluation-final.bixF5yHV` |
