# Kubernetes 라우팅 픽스처

이 차트는 승인된 시험 네임스페이스에 HTTP 앱과 Service, HTTPRoute 또는 Ingress를 준비한다. 의존하는 Gateway와 IngressClass는 시험 랩이 먼저 준비한다. `routing.host`, `routing.gateway`, `routing.ingressClass`로 랩의 값을 지정한다.

```sh
image=$(awk -F '|' '$1 == "image" && $2 == "busybox" { print $3 "@" $4 }' tools/versions.lock)
helm template fixture deploy/helm/route-fixture --set-string image="$image"
helm template fixture deploy/helm/route-fixture --set-string image="$image" --set routing.mode=ingress
```

응답의 표준 본문은 `codename-oci-fixture`다.
