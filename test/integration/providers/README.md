# IR-5 공급자 통합 시험

`make test-providers`는 `PROVIDER_MODE=mock`에서 실행한다. 로컬 Docker 기본 컨텍스트가 필요하다. 시험은 임시 HTTPS 리스너, 고정 PostgreSQL 이미지, 내부 Docker 네트워크에 띄운 고정 Pebble과 Traefik을 사용한다. 실제 공급자 자격이나 계정은 필요 없다.

| 경로 | 확인하는 동작 |
|---|---|
| Cloudflare DNS | 존과 레코드 소유권 검증, 쓰기 응답 유실 뒤 재조회, 429·503과 Retry-After, 권한 재검증 |
| Cloudflare Tunnel | PATCH 응답 유실 뒤 토큰 재조회, 접수 전 실패 시 같은 버전에서 새 비밀로 교체, 토큰의 터널·승인 계정·단계 결속, 접수 후 효과 중복 방지, 일반 터널 생성 결과 불명의 운영자 확인 |
| Tailscale | OAuth 범위·tailnet, 단회 가입 키와 노드 결속, 과권한 키 회수, 429·503과 Retry-After, 발급 응답 유실, 접수 뒤 중복 발급 방지 |
| 실제 PostgreSQL 역할 | 발급 전 시각 커밋, 리스 유실 뒤 `Held(result-unknown)`, 660초 경계, 같은 승인 버전 재개, 접수 멱등·잘못된 단계/버전·암호문 거부 |
| 공통 HTTPS | 같은 출처의 리다이렉트도 거부, 미신뢰 CA와 SNI 이름 불일치 거부, 오류·구조화 로그·감사 입력의 합성 카나리와 파생 표현 검사 |
| Pebble | 실제 ACME 디렉터리의 TLS 신뢰, Traefik HTTP-01 발급, WSS와 키 로그 비노출 |

공급자 봉인 시험은 `CODENAME_SECRET_RECIPIENTS_FILE`에 섞인 공개 수신 키 중 `connector`·`tailnet-join`만 접수에 쓰이는지 확인한다. 실제 역할 시험은 단계 행의 시각을 조정해 11분 경계를 확인한다. Traefik이 ACME 발급을 수행하며, Pebble 디렉터리를 읽는 별도 요청에서 공통 egress를 확인한다. 장시간 DNS 장애와 갱신 복구는 IR-5 라우팅 게이트의 `TestPebbleHTTP01Renewal`이 계속 확인한다.

```sh
go test -tags=integration -race -count=1 ./test/integration/providers
python3 -I test/integration/providers/mutations.py --database
```

변이 실행기는 Go 오버레이 파일로 보호 장치 하나를 바꿔 지정한 검사가 실패하는지 확인한다. 작업 트리와 실제 자격은 사용하지 않으며 빌드 실패는 변이 검출로 집계하지 않는다.
