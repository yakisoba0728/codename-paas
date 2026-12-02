# IR-1 PostgreSQL 시험

`make test-migrations`는 잠금 파일의 PostgreSQL 18.7 이미지를 B2 `testkit.Postgres`의 격리 컨테이너에서 loopback으로 열고, 설치용 로그인으로 goose Up/Down/Up을 실행한다. 갱신된 D-059 SQL을 실제 역할별 로그인으로 실행하고 권한 레지스트리를 카탈로그와 대조한다. 이후 pgx 풀 하나에서 커밋·롤백·취소 후 PID가 같고 범위가 지워졌는지, 정리가 불명인 연결이 폐기되는지, 조직 경계와 복합 FK가 거부되는지 검사한다. 어댑터 커버리지는 `dist/ci/run.*/postgres-coverage.out`에 남는다.

소스 스냅숏 이관과 생성 순서는 다음과 같다. `BLUEPRINT_DIR`에는 설계 작업 폴더의 `final/blueprint` 절대 경로를 넘긴다. QA4 시드는 같은 설계 작업 폴더의 `review/`에서 읽는다.

```sh
make sync-postgres check-postgres-source BLUEPRINT_DIR=/path/to/final/blueprint
make check-sql-generated
make test-migrations
```

`sync-postgres`는 이관 직후 sqlc를 실행한다. `check-postgres-source`는 설계 원천과 커밋 대상 DDL·시험 벡터를 바이트 단위로 비교한다. `check-sql-generated`는 별도 임시 디렉터리에 재생성하고 생성 결과의 추가·삭제·내용 차이를 실패로 처리한다. sqlc의 정적 카탈로그가 마이그레이션의 `SET LOCAL search_path`를 반영하지 않아 생성 쿼리는 고정된 풀의 검색 경로로 테이블을 해석한다.

일반 `go test -race ./...`는 DB 없는 단위 시험을 실행한다. Docker를 쓰는 시험은 공통 러너가 B2 하네스의 실행 단위와 정리 콜백을 사용한다. `make test-race`, `make cover`, `make ci-pr`, `make ci-round IR=0`은 격리된 시험 DB를 연결해 핵심 패키지별 커버리지를 계산한다. 운영 설치기의 마이그레이션 잠금과 복구는 설치 단위에서 배선한다.
