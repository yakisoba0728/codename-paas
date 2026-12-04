# D-035 로컬 출시 후보

Ubuntu Linux amd64 호스트에서 실행한다. `SHA`는 이 저장소에 있는 40자리 커밋이다. `scripts/ci/install-tool`이 해당 커밋의 잠금 파일에 맞춰 Go 보조 도구를 준비한다. 로컬 cosign 개인 키와 공개 키는 작업트리 밖에 둔다. cosign에 키 암호를 입력하거나 호출 환경에서 `COSIGN_PASSWORD`를 전달한다.

```sh
CANDIDATE_SHA="$SHA" CANDIDATE_KEY="$KEY" CANDIDATE_PUBLIC_KEY="$PUB" make release-local-candidate
```

기본 출력은 `dist/local-candidate/$SHA`다. `CANDIDATE_OUT`으로 새 출력 디렉터리를, `CANDIDATE_REGISTRY_PORT`로 루프백 포트(기본 32500)를 지정할 수 있다. CLI·CP·에이전트의 SHA-256과 커넥터의 OCI 인덱스·플랫폼 digest는 `BOM.tsv`에 있다. 출력에는 OCI 레이아웃, SPDX SBOM, 설치 파일, Cosign 검증 번들과 OCI 서명이 포함된다. 베이스 이미지는 후보의 잠금 파일에 있는 플랫폼 digest를 쓴다. 서명한 설치 패키지의 OCI 참조와 tar blob digest는 `PACKAGE_OCI`와 `PACKAGE_BLOB_DIGEST`에 있다. 저장소는 127.0.0.1에서만 듣는다.

게스트에 패키지와 검증 도구를 전달하고 별도 경로로 신뢰한 공개 키를 제공한다. 설치 전에 다음 명령을 실행한다.

```sh
scripts/release/verify-local-candidate.sh "$BUNDLE" "$SHA" "$COSIGN" "$TRUSTED_PUB"
```

`VERIFY.txt`는 호스트에서 재검증할 명령이다. VM에서는 SSH 포트 전달로 같은 루프백 주소를 사용한다. `VERIFY.txt`의 패키지 OCI 서명을 확인한 뒤 레지스트리의 manifest를 확인한다. 고정된 digest로 tar blob을 가져오고 검증한 공개 키로 패키지의 체크섬 매니페스트를 검사한다. 같은 방법으로 커넥터 OCI 서명을 검사하고 digest로 pull할 수 있다. 로컬 키 서명은 키의 신뢰를 근거로 검증한다. 공개 출시에는 별도의 승인 서명과 채널 검증이 필요하다.

재현성 대조는 같은 SHA를 새 디렉터리와 포트로 다시 빌드해 `BOM.tsv`를 비교한다. 서명 생성값과 Syft 문서 식별자·생성 시각은 실행마다 달라질 수 있다. 검증 뒤 해당 실행의 컨테이너를 정리한다.

```sh
docker rm -fv "$(cat "$BUNDLE/REGISTRY_ID")"
```
