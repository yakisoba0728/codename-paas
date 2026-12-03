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

온라인 인덱스 이관(`*_index.sql`)과 `river_job_state_indexes`는 실패하면 버전을 기록하지 않는다. 원인이 끝난 뒤 goose를 다시 실행하면 이어서 적용되고, goose가 출력하는 오류 메시지에도 원인과 재시도 안내가 들어 있다.

- `55P03`(`lock_not_available`): INVALID 인덱스를 지우려는데 다른 goose 실행이 그 인덱스를 만들고 있거나 VACUUM·ANALYZE·autovacuum이 표를 쥐고 있다. River 상태 인덱스에서는 `queue.Migrate`나 다른 goose 실행이 인덱스를 만드는 중이다. 그 작업이 끝난 뒤 다시 실행한다. `river_job_state_indexes`가 River 표 잠금을 `lock_timeout` 5초 안에 얻지 못해도 같은 코드로 실패하고, 메시지에 대상 인덱스를 적는다. 오래 열린 River 트랜잭션이 끝난 뒤 다시 실행하거나, 쓰기를 막지 않고 인덱스를 만드는 `queue.Migrate`를 먼저 실행한다.
- `55000`(`object_not_in_prerequisite_state`): 겹친 goose 실행이 만들던 인덱스가 아직 유효하지 않다. 다른 goose 실행이 끝난 뒤 다시 실행하면 정리 블록이 남은 INVALID 인덱스를 지우고 새로 만든다. `river_job_state_indexes`에서는 실행 도중 `queue.Migrate`가 River 표를 만들고 상태 인덱스를 끝내지 못했다. 다시 실행하면 없거나 INVALID인 상태 인덱스를 만든다.

설치 마이그레이션 실행기(`ExpandSchema`)의 migrator 세션과 그 실행기가 넘기는 goose URL은 `lock_timeout`을 1분(`ports.MigrationLockTimeout`)으로 둔다. 이관 SQL이 거래 안에서 더 짧게 정한 값(`river_job_state_indexes`의 5초)은 그 거래 안에서 우선한다. 1분 넘게 잠금을 기다린 문장은 `55P03`(`canceling statement due to lock timeout`)으로 실패하고 그 이관의 버전 행은 기록되지 않는다. 앞서 끝난 이관의 행은 남는다. 동시 색인 생성이 기다리다 실패하면 INVALID 인덱스가 남고, 다시 실행하면 위의 정리 블록이 지운 뒤 새로 만든다. 실행기는 잠금을 잡은 뒤 migrator 로그인의 다른 세션이 1초 안에 사라지지 않으면 DDL 없이 `ErrMigrationBusy`로 끝나고 남은 세션의 pid를 오류에 적는다. 실행기가 죽어도 goose의 DB 백엔드는 실행 중이던 문장이 끝날 때까지 남기 때문이다. 실행기는 그 백엔드를 끝내지 않는다. 그 세션이 끝난 뒤 다시 실행하면 기록되지 않은 이관부터 이어서 적용한다. `TestPostgresExpandLeftSession`이 일반 DDL과 동시 색인 생성 중에 죽은 실행기로 이를 확인한다.
