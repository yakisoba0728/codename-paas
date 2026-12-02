# 의존성

IR-0 빌드·부팅 골격은 Go 1.27 표준 라이브러리만 사용한다. 배포 바이너리에 링크하는 외부 모듈과 제품 시험 모듈은 현재 0개이며, `go.sum`은 비어 있다. 릴리스 도구는 별도 도구 BOM으로 취급한다.

| 도구 | 버전 | 유지보수 | 용도와 선택 근거 | 라이선스 |
|---|---|---|---|---|
| golangci-lint | v2.15.0 | golangci | 한 구성으로 dupl, gocognit와 보안 분석기를 실행한다. 개별 실행 설정의 불일치를 줄인다. | GPL-3.0, 개발 도구 예외 |
| go-arch-lint | v1.19.3 | fe3dback | 패키지 허용 간선을 선언한다. 바이너리 전체 전이 의존은 표준 Go의 `go list` 출력으로 추가 검증한다. | MIT |
| Staticcheck | 모듈 v0.8.2 | honnef.co | `go vet`을 보완하는 독립 정적 분석이다. | MIT |
| govulncheck | v1.10.0 | Go 프로젝트 | 모듈 목록뿐 아니라 알려진 취약 심벌의 도달 여부를 검사한다. | BSD-3-Clause |
| gosec | v2.30.0 | SecureGo | 지정 규칙과 전체 높은 위험도를 별도로 검사한다. | Apache-2.0 |
| Syft | v1.57.2 | Anchore | 소스 모듈 목록 대신 실제 배포 바이너리에서 SBOM을 만든다. | Apache-2.0 |

`tools/versions.lock`에 청사진 §11의 도구, 런타임과 설치 아티팩트 핀을 기록한다. Go 도구는 `scripts/ci/install-tool`이 체크섬 DB를 사용하는 `go install 경로@버전`으로 설치한다. 설치 위치 `bin/tools/`와 증거 위치 `dist/ci/`는 Git 추적에서 제외된다. 레지스트리 이미지와 외부 설치 아티팩트의 다운로드는 환경 하네스가 맡는다.

`scan-security`와 `ci-round IR=0`은 바이너리별 Syft 증거를 저장하고 분류하지 못한 외부 라이선스를 실패로 표시한다. MPL-2.0 의존을 도입하는 회차에는 고지 및 소스 제공 조건의 모듈별 증거를 함께 연결한다.
