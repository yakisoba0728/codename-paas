//go:build integration

package testkit

import (
	"os"
	"strings"
	"testing"

	"github.com/codename-dev/codename/test/fixtures"
)

func TestLiveImagePins(t *testing.T) {
	root, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile("tools/versions.lock")
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]string{
		"postgres": postgresImage, "docker": dindImage, "busybox": fixtures.OCIImage,
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 4 || fields[0] != "image" {
			continue
		}
		if image, ok := pins[fields[1]]; ok {
			if image != fields[2]+"@"+fields[3] {
				t.Errorf("%s: image pin differs from tools/versions.lock", fields[1])
			}
			delete(pins, fields[1])
		}
	}
	if len(pins) != 0 {
		t.Fatalf("image pins absent from tools/versions.lock: %v", pins)
	}
}
