# IR2-B-01 작업 전달 적합성

저장소 루트에서 PostgreSQL 18.7 테스트 컨테이너로 실행한다.

```sh
TESTCONTAINERS_RYUK_DISABLED=true CODENAME_TEST_POSTGRES=1 \
  go test -race -count=1 -tags=integration -v ./test/integration/queue
```

같은 시험이 River와 `SKIP LOCKED`에 대해 실행된다. 재시작 시험은 자식 프로세스가 초기 임대 만료를 넘겨 갱신한 뒤 SIGKILL을 보내고, 새 소비자가 다시 받아 업무 완료를 커밋하기까지의 시간을 기록한다. 시험의 작업 타임아웃은 4초, 구조 판정은 5초다. 제품 기본값은 각각 22분, 23분이다.

설치 시 `codename_migrator` 역할에서 `queue.Migrate`를 실행한 다음 고정 설치 UUID로 `psql -v ON_ERROR_STOP=1 -v INSTALLATION_ID=… -f db/river-access.sql`을 적용한다. `queue.Migrate`는 River 이관 뒤 상태별 부분 인덱스 `codename_river_job_available`, `codename_river_job_scheduled`, `codename_river_job_running`을 트랜잭션 밖에서 `CREATE INDEX CONCURRENTLY`로 보장한다. 실패한 동시 생성이 남긴 INVALID 인덱스는 다시 실행할 때 동시에 지우고 새로 만든다. `river-access.sql`의 권한 트랜잭션에는 인덱스 DDL이 없다. goose만으로 갱신하는 기존 설치에서는 `river_job_state_indexes` 이관이 같은 인덱스를 보장한다. goose는 조건부로 동시 생성을 실행할 수 없으므로 이 이관은 River 표가 있고 인덱스가 없거나 INVALID일 때만 인덱스마다 짧은 트랜잭션에서 일반 `CREATE INDEX`를 실행하고 잠금 대기를 `lock_timeout` 5초로 제한한다. 그 생성 동안 River 쓰기는 기다린다. 유효한 인덱스는 카탈로그만 확인하고 표를 잠그지 않으므로, goose보다 먼저 `queue.Migrate`를 실행하면 이 이관은 River 쓰기를 멈추지 않는다. `queue.Migrate` 실행은 advisory 잠금 `codename/queue/migrate`로 직렬화되어, 겹쳐 시작한 실행은 앞 실행이 끝날 때까지 기다린다. 이 이관도 블록마다 같은 잠금을 시도해, 잡혀 있으면 생성 중인 인덱스를 건드리지 않고 `lock_not_available`로 바로 실패한다. 새 설치에서 실행 도중 River 표가 생기면 마지막 블록은 세 인덱스가 모두 유효할 때만 버전을 기록하게 한다. 재시도는 [PostgreSQL 시험 README](../postgres/README.md)의 이관 실패 안내를 따른다. API의 apply 트랜잭션은 `TenantTx.Outbox().InsertNotice`를 호출한다. worker는 `OpenWorker`, `NewRiver`, `Worker.Run`을 조립하고 서명 전 검증한 단계 입력을 `EnsureStep`으로 영속한다. 수신함 소비자는 `ReceiptProcessor`에 R2-A의 검증기를 연결한다. 시험의 검증기는 전용 Ed25519 키를 사용한다.
