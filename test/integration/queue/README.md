# IR2-B-01 작업 전달 적합성

저장소 루트에서 PostgreSQL 18.7 테스트 컨테이너로 실행한다.

```sh
TESTCONTAINERS_RYUK_DISABLED=true CODENAME_TEST_POSTGRES=1 \
  go test -race -count=1 -tags=integration -v ./test/integration/queue
```

같은 시험이 River와 `SKIP LOCKED`에 대해 실행된다. 재시작 시험은 자식 프로세스가 초기 임대 만료를 넘겨 갱신한 뒤 SIGKILL을 보내고, 새 소비자가 다시 받아 업무 완료를 커밋하기까지의 시간을 기록한다. 시험의 작업 타임아웃은 4초, 구조 판정은 5초다. 제품 기본값은 각각 22분, 23분이다.

설치 시 `codename_migrator` 역할에서 `queue.Migrate`를 실행한 다음 고정 설치 UUID로 `psql -v ON_ERROR_STOP=1 -v INSTALLATION_ID=… -f db/river-access.sql`을 적용한다. API의 apply 트랜잭션은 `TenantTx.Outbox().InsertNotice`를 호출한다. worker는 `OpenWorker`, `NewRiver`, `Worker.Run`을 조립하고 서명 전 검증한 단계 입력을 `EnsureStep`으로 영속한다. 수신함 소비자는 `ReceiptProcessor`에 R2-A의 검증기를 연결한다. 시험의 검증기는 전용 Ed25519 키를 사용한다.
