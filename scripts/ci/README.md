# IR-0 빌드·부팅 게이트

Go 1.27.4, Bash, Python 3, Git, GCC(race 시험), flock이 필요하다. `make ci-round IR=0`은 빌드, vet, 린트, 직접 및 전이 import, 린터 부정 픽스처, race·핵심 패키지 커버리지, 실제 바이너리 부팅, 취약점 및 바이너리별 SBOM을 검사한다. 각 실행은 `dist/ci/run.*`에 증거를 남긴다.

`make build boot-smoke`는 플랫폼 역할 네 개와 에이전트의 부팅 및 종료를 검사한다. CP 역할을 실제 기동하는 경로는 비root 사용자가 필요하다. 구성 단위 시험에서 별도로 실제 UID 또는 유효 UID가 0인 경우의 기동 거부를 검사한다.

`CI_BASE=<병합 기준 커밋> make ci-round IR=0`은 변경된 Go 파일의 주석·TODO와 시험 변경 후보를 해당 기준부터 평가한다. PR 본문에서 `Test change reason: 사유`로 단언 수정·삭제, 코퍼스 삭제, 골든 변경을 설명한다. 로컬 재현에는 `CI_TEST_CHANGE_REASON`을 쓸 수 있다.

계약 생성·비교와 Docker·k3s 하네스는 담당 단위의 구현이 합류할 때 연결한다. 야간과 RC 워크플로는 공통 게이트를 수동 실행할 수 있다.

CI는 Runquill 일회용 러너에서 돈다. 러너 이미지에 없는 시스템 도구는 `scripts/ci/runner-prereqs`가 작업 시작 때 채운다. 각 워크플로는 실행마다 고유한 `runquill-{run_id}-{attempt}-gates` 라벨을 쓰고, 공통 단계는 `.github/actions/ci-round`에 둔다.
