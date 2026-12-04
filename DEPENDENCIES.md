# 의존성

Go 직접 모듈은 `go.mod`와 함께 갱신한다. 데이터베이스·Docker·Kubernetes SDK의 제품 어댑터 사용 범위는 회차별로 늘어난다.

| 직접 모듈 | 버전 | 유지보수 | 용도와 대안 | 라이선스 |
|---|---|---|---|---|
| `connectrpc.com/connect` | `v1.21.1` | ConnectRPC | 에이전트 RPC와 표준 HTTP 통합. 별도 gRPC 런타임을 두지 않는다. | Apache-2.0 |
| `filippo.io/age` | `v1.4.0` | Filippo Valsorda | 비밀값 봉투 암호화와 노드 봉인 키 재봉인. 자체 암호 구성을 만들지 않는다. | BSD-3-Clause |
| `github.com/aws/aws-sdk-go-v2` | `v1.49.0` | AWS | 명시 자격과 SigV4 서명. 전역 config·자격 탐색 패키지는 쓰지 않는다. | Apache-2.0 |
| `github.com/aws/aws-sdk-go-v2/service/s3` | `v1.117.1` | AWS | S3 호환 백업 저장소 요청. 제한 자격·endpoint·egress를 명시 전달한다. | Apache-2.0 |
| `github.com/containerd/errdefs` | `v1.0.0` | containerd | Docker Engine이 반환한 리소스 부재를 분류한다. | Apache-2.0 |
| `github.com/getkin/kin-openapi` | `v0.153.0` | kin-openapi | OpenAPI 계약·예제 검증. 제품 생성 코드와 별도로 스키마를 읽는다. | MIT |
| `github.com/go-chi/chi/v5` | `v5.5.0` | go-chi | strict API 생성기의 라우터. 수동 `net/http` 경로 등록을 피한다. | MIT |
| `github.com/godbus/dbus/v5` | `v5.2.2` | godbus | 빌더 호스트의 firewalld 재적재 신호 구독. D-Bus 인증과 프레이밍을 재사용한다. | BSD-2-Clause |
| `github.com/google/go-containerregistry` | `v0.22.1` | Google | 로컬 출시 후보의 커넥터 OCI 이미지 구성과 루프백 레지스트리 게시. | Apache-2.0 |
| `github.com/google/jsonschema-go` | `v0.4.3` | Google | MCP 도구 입출력과 OpenAPI 레코드의 JSON Schema 2020-12 검증. 자체 스키마 검증기를 두지 않는다. | MIT |
| `github.com/jackc/pgx/v5` | `v5.13.0` | jackc | PostgreSQL의 트랜잭션·타입 및 실환경 왕복. `database/sql`보다 직접 드라이버 API를 쓴다. | MIT |
| `github.com/moby/moby/api` | `v1.57.0` | Moby | Docker Engine 타입. 수작업 JSON 계약을 대체한다. | Apache-2.0 |
| `github.com/moby/moby/client` | `v0.6.3` | Moby | Docker Engine 협상·수명 주기. 제품에서 Docker CLI 파싱을 피한다. | Apache-2.0 |
| `github.com/modelcontextprotocol/go-sdk` | `v1.9.0` | MCP 프로젝트 | 로컬 MCP stdio 협상·도구 등록. JSON-RPC 프레이밍을 직접 구현하지 않는다. | Apache-2.0 / MIT |
| `github.com/oapi-codegen/runtime` | `v1.9.1` | oapi-codegen | 생성 서버·클라이언트의 직렬화·바인딩. 바인딩 코드를 직접 유지하지 않는다. | Apache-2.0 |
| `github.com/opencontainers/image-spec` | `v1.1.1` | Open Container Initiative | Docker에 적재할 OCI 이미지 레이아웃·매니페스트·디스크립터 타입. | Apache-2.0 |
| `github.com/riverqueue/river` | `v0.51.2` | River | PostgreSQL 거래 큐의 전달·재시도·작업자. M0 A 적합성 통과, 최소 SKIP LOCKED 구현은 적합성 기준으로만 유지한다. | MPL-2.0 (원본 파일 무수정, 고지 준수) |
| `github.com/riverqueue/river/riverdriver/riverpgxv5` | `v0.51.2` | River | River의 pgx v5 드라이버. 제품 거래와 같은 연결 풀을 쓴다. | MPL-2.0 (원본 파일 무수정, 고지 준수) |
| `github.com/riverqueue/river/rivertype` | `v0.51.2` | River | 작업 행·재시도 정책 타입. | MPL-2.0 (원본 파일 무수정, 고지 준수) |
| `github.com/sigstore/sigstore` | `v1.11.3` | Sigstore | TUF 시험의 메타데이터 서명 생성. 제품에도 go-tuf 전이 의존으로 포함된다. | Apache-2.0 |
| `github.com/spf13/cobra` | `v1.10.2` | spf13 | CLI 명령 트리·도움말·플래그. 계획·인가 판단은 API가 하고 CLI는 표면만 맡는다. | Apache-2.0 |
| `github.com/testcontainers/testcontainers-go` | `v0.45.0` | Testcontainers | 통합 시험에서 이미지·컨테이너 프로비저닝을 공유한다. 개별 Docker CLI 설정을 대체한다. | MIT |
| `github.com/theupdateframework/go-tuf/v2` | `v2.6.0` | The Update Framework | 플랫폼 릴리스 메타데이터 검증과 신뢰 루트 교체. | Apache-2.0 |
| `github.com/zalando/go-keyring` | `v0.2.8` | Zalando | 운영체제 키링에 CLI 자격을 보관한다. 키링을 사용할 수 없으면 보호된 프로세스 입력을 사용한다. | MIT |
| `go.yaml.in/yaml/v3` | `v3.0.6` | YAML 프로젝트 | YAML 계약·픽스처 파싱. JSON 사전 변환 단계를 줄인다. | MIT / Apache-2.0 |
| `golang.org/x/crypto` | `v0.59.0` | Go 프로젝트 | Argon2id 암호 해시. 표준 라이브러리에 없는 KDF만 쓰고 나머지 암호는 표준 라이브러리를 우선한다. | BSD-3-Clause |
| `golang.org/x/sys` | `v0.50.0` | Go 프로젝트 | 빌더의 Linux nf_tables 신호 구독과 파일시스템 여유 공간 조회. | BSD-3-Clause |
| `golang.org/x/term` | `v0.48.0` | Go Authors | CLI의 TTY 확인과 비밀번호·MFA 입력의 화면 에코 차단 | BSD-3-Clause |
| `golang.org/x/mod` | `v0.42.0` | Go 프로젝트 | 서명된 릴리스 버전과 최소 안전 버전의 SemVer 비교. | BSD-3-Clause |
| `google.golang.org/protobuf` | `v1.36.12` | Go Protobuf | 에이전트 생성 타입·리플렉션·정규 인코딩. 수작업 프로토콜 타입을 피한다. | BSD-3-Clause |
| `k8s.io/api` | `v0.37.3` | Kubernetes | Kubernetes 리소스 타입. 수동 JSON 선언을 대체한다. | Apache-2.0 |
| `k8s.io/apimachinery` | `v0.37.3` | Kubernetes | 메타데이터·UID·오류·직렬화. 런타임의 API 공통 규칙을 재사용한다. | Apache-2.0 |
| `k8s.io/client-go` | `v0.37.3` | Kubernetes | 제한된 자격 및 타입 기반 리소스 왕복. 제품에서 kubectl 호출을 피한다. | Apache-2.0 |
| `modernc.org/sqlite` | `v1.64.0` | modernc | 노드 로컬 저널·스풀의 cgo 없는 SQLite. 에이전트 정적 빌드를 유지한다. | BSD-3-Clause. SQLite 원본은 public domain이며 전이 고지·시험 픽스처는 파일별로 SBOM에서 분류한다. |
| `sigs.k8s.io/gateway-api` | `v1.7.0` | Kubernetes SIG Network | HTTPRoute·Gateway 타입과 적용 입력. 수동 비정형 객체를 피한다. | Apache-2.0 |

전이 모듈의 해결 버전과 체크섬은 `go.mod`와 `go.sum`이 기록한다. 실제 제품에서 사용하는 범위와 라이선스는 바이너리별 SBOM으로 판정하고, 통합 시험 전용 라이브러리의 합류는 배포 의존 경계에서 검사한다. Go 도구와 Redocly는 개발 도구 BOM에 속한다.

go-tuf와 sigstore가 끌어오는 전이 모듈 `github.com/sigstore/protobuf-specs`, `google.golang.org/genproto/googleapis/api`, `github.com/youmark/pkcs8`, `github.com/secure-systems-lab/go-securesystemslib`, `github.com/cenkalti/backoff/v5`는 표에 올리지 않고 SBOM·라이선스 게이트로 대조한다. `tools/versions.lock`의 `module` 행은 `go.mod`의 같은 모듈 버전과 같아야 하며 `scripts/ci/check`가 `tools/quality/dependencies.py`로 대조한다.

| 도구 | 버전 | 유지보수 | 용도와 선택 근거 | 라이선스 |
|---|---|---|---|---|
| golangci-lint | v2.15.0 | golangci | 한 구성으로 dupl, gocognit와 보안 분석기를 실행한다. 개별 실행 설정의 불일치를 줄인다. | GPL-3.0, 개발 도구 예외 |
| go-arch-lint | v1.19.3 | fe3dback | 패키지 허용 간선을 선언한다. 바이너리 전체 전이 의존은 표준 Go의 `go list` 출력으로 추가 검증한다. | MIT |
| Staticcheck | 모듈 v0.8.2 | honnef.co | `go vet`을 보완하는 독립 정적 분석이다. | MIT |
| govulncheck | v1.10.0 | Go 프로젝트 | 모듈 목록뿐 아니라 알려진 취약 심벌의 도달 여부를 검사한다. | BSD-3-Clause |
| gosec | v2.30.0 | SecureGo | 지정 규칙과 전체 높은 위험도를 별도로 검사한다. | Apache-2.0 |
| Syft | v1.57.2 | Anchore | 소스 모듈 목록 대신 실제 배포 바이너리에서 SBOM을 만든다. | Apache-2.0 |

`tools/versions.lock`에 청사진 §11의 도구, 런타임과 설치 아티팩트 핀을 기록한다. Go 도구는 `scripts/ci/install-tool`이 체크섬 DB를 사용하는 `go install 경로@버전`으로 설치한다. 설치 위치 `bin/tools/`와 증거 위치 `dist/ci/`는 Git 추적에서 제외된다. 레지스트리 이미지와 외부 설치 아티팩트의 다운로드는 환경 하네스가 맡는다.

MinIO 커뮤니티 포크 이미지 `pgsty/minio`(`RELEASE.2026-08-04T00-00-00Z`, AGPL-3.0)는 S3 SigV4 PUT·GET 통합 시험에서 서명을 검증하는 전용 컨테이너다. [릴리스](https://github.com/pgsty/silo/releases/tag/RELEASE.2026-08-04T00-00-00Z)

`scan-security`와 `ci-round IR=0`은 바이너리별 Syft 증거를 저장하고 분류하지 못한 외부 라이선스를 실패로 표시한다. MPL-2.0 의존을 도입하는 회차에는 고지 및 소스 제공 조건의 모듈별 증거를 함께 연결한다.
