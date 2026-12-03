# IR-2 D 역할 경계 시험

backend에서 실행한다.

```sh
TESTCONTAINERS_RYUK_DISABLED=true CODENAME_TEST_POSTGRES=1 \
  go test -tags integration -count=1 -v ./test/integration/roles
python3 -I test/integration/roles/uid_boundaries.py
```

PostgreSQL 시험은 18.7 번들에 제품 역할 DDL과 마이그레이션을 적용한다.
실제 gateway 로그인으로 수신함 INSERT를 확인하고, 수신함 조회·수정·삭제와 교차 조직 INSERT, 업무·폐기·큐 접근이 `42501`로 거부되는지 검사한다.
QR-11 DB 표본은 역할 연결을 닫고 2초 안정화한 뒤 300ms 간격으로 5회 수집한다.
M0와 같은 기준으로 모든 `postgres` 프로세스의 `VmRSS`를 합하고 최고 표본을 보고한다. 표본 수집용 관리자 연결도 합계에 포함한다.

UID 시험은 Docker에서 독립 비root UID로 IPC 시험 프로세스를 띄운다.
정상 피어의 왕복 요청, 다른 클라이언트 UID의 요청 거부, 서버 UID 불일치 거부, signer와 나머지 세 UID의 키 파일 읽기 판정을 검사한다.

제품 바이너리 네 역할을 가동하는 QR-11 CP 측정과 전체 실행 경로 시험에는
CLI 역할 분기, signer 승인 저장소, gateway 세션 권위·중계, worker 제품 영수증 검증 구현이 필요하다.
