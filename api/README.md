# REST·에이전트 계약

`api/sync.sh /경로/final/blueprint`로 청사진의 OpenAPI·proto 및 서명 픽스처를 이관한다. 이 명령은 §5 작업표를 대조하고 CLI·MCP 기준 목록을 갱신한 뒤 코드를 생성하고 계약 게이트를 실행한다. 원천은 읽기 전용이다.

- `api/sync.sh --check /경로/final/blueprint`는 원천 바이트를 비교한다.
- `api/generate.sh`는 저장소의 잠금 파일에 지정한 oapi-codegen·Buf·protoc 플러그인으로 REST 클라이언트, strict 서버와 미노출 404 응답, Connect·protobuf 코드를 생성한다.
- `api/generate.sh --check`는 임시 경로에 생성한 파일을 커밋 대상 디렉터리와 비교한다.
- `test/contract/check.sh`는 Go 계약 시험, Buf lint·breaking, 패리티와 생성 차이를 확인한다. 청사진 경로를 인수로 주면 원천 바이트와 §5 작업표도 대조한다.
- `go run ./tools/parity -catalog 경로/catalog.json`은 별도 표면 카탈로그를 검사한다. 기본 기준 목록은 `test/contract/testdata/catalog.json`이다.

Buf breaking은 `test/contract/testdata/agent-v1.binpb`에 보존한 최초 에이전트 계약을 기준으로 삼는다. 다른 호환 기준을 검증할 때는 `CODENAME_BUF_BASELINE`을 지정한다. 원천 이관은 이 기준을 그대로 사용한다.

§3 포트 서명과 §4 도메인 모델이 바뀌면 Go 타입을 개정하고 계약 게이트를 다시 실행한다. 서명 형식에 필드나 반복 집합이 추가되면 `internal/workcodec` 규칙과 고정 벡터를 함께 검토한다.
