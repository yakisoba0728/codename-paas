package validate

import (
	"strings"
	"testing"
)

func TestRegistryImage(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	accepted := map[string]ImageReference{
		"registry.example.test/team/app":               {Origin: "https://registry.example.test", Repository: "team/app"},
		"registry.example.test/app:v1.2_rc-3":          {Origin: "https://registry.example.test", Repository: "app"},
		"registry.example.test:5000/team/app":          {Origin: "https://registry.example.test:5000", Repository: "team/app"},
		"localhost:5000/app":                           {Origin: "https://localhost:5000", Repository: "app"},
		"registry.example.test/app@sha256:" + digest:   {Origin: "https://registry.example.test", Repository: "app", Digest: digest},
		"registry.example.test/a/b:T@sha256:" + digest: {Origin: "https://registry.example.test", Repository: "a/b", Digest: digest},
		"docker.io/library/nginx":                      {Origin: "https://docker.io", Repository: "library/nginx"},
	}
	for image, want := range accepted {
		got, err := RegistryImage(image)
		if err != nil || got != want {
			t.Errorf("RegistryImage(%q) = %+v, %v; want %+v", image, got, err, want)
		}
	}
	rejected := []string{
		"", "nginx", "library/nginx", "localhost/app", "registry.example.test", "registry.example.test/",
		"https://registry.example.test/app", "user@registry.example.test/app", "user:pass@registry.example.test/app",
		"Registry.example.test/app", "registry.example.test./app", "registry.example.test:443/app",
		"registry.example.test:/app", "registry.example.test:05000/app", "registry.example.test:0/app",
		"registry.example.test:65536/app", "registry.example.test//app", "registry.example.test/app/",
		"registry.example.test/team//app", "registry.example.test/App", " registry.example.test/app",
		"registry.example.test/app ", "registry.example.test/ap p", "registry.example.test/app:", "registry.example.test/app:-tag",
		"registry.example.test/app:" + strings.Repeat("t", 129), "registry.example.test/app:a:b", "registry.example.test/app@",
		"registry.example.test/app@" + digest, "registry.example.test/app@sha512:" + digest,
		"registry.example.test/app@sha256:" + digest[:63], "registry.example.test/app@sha256:" + strings.ToUpper(digest),
		"registry.example.test/app@sha256:" + digest + "@sha256:" + digest, "registry.example.test/app@sha256:" + digest + ":tag",
		"[::1]:5000/app", "registry.example.test/" + strings.Repeat("a", 240),
	}
	for _, image := range rejected {
		if got, err := RegistryImage(image); err == nil {
			t.Errorf("RegistryImage(%q) = %+v, want a rejection", image, got)
		}
	}
}
