package testkit

import (
	"strings"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

func mountAt(path string) func(*runtime.ResolvedPlacement, *runtime.Observation) {
	return func(in *runtime.ResolvedPlacement, _ *runtime.Observation) { in.Docker.Volumes[0].MountPath = path }
}

func extraMount(claim work.ID, path string) func(*runtime.ResolvedPlacement, *runtime.Observation) {
	return func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
		in.Docker.Volumes = append(in.Docker.Volumes, runtime.DockerVolume{ClaimID: claim, PinnedTargetID: in.Target.TargetID, MountPath: path})
	}
}

var DockerAdvisoryPlacements = []struct {
	Suite, ID string
	Change    func(*runtime.ResolvedPlacement, *runtime.Observation)
	Want      errcode.Code
}{
	{"CT-VOL-01", "GHSA-66v7-g3fh-47h3", mountAt("/data/../../etc"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-9m66-74x3-5mwr", mountAt("uploads"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-56g6-wjr4-5q7p", mountAt("/"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-h542-rh5v-qgj2", mountAt("/proc/self/root"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-phrr-h3mm-9vp6", mountAt(`/data/patch\..\host`), errcode.REQ006},
	{"CT-VOL-01", "GHSA-24mp-fc9q-c884", mountAt(runtime.WorkloadEntrypoint), errcode.REQ006},
	{"CT-VOL-01", "GHSA-98j8-6vjr-c3xw", mountAt("/srv/www/./public"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-x2r4-3gv4-jv6x", mountAt("/run/secrets/compose"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-5mqv-h2xh-fvhg", mountAt("/sys/fs/cgroup"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-jrg5-2gj5-h827", mountAt("/dev/sda"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-qcf5-jjjp-7794", mountAt("/" + strings.Repeat("f", 128)), errcode.REQ006},
	{"CT-VOL-01", "GHSA-q33h-22xm-4cgh", mountAt("/import\x00.sql"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-wcp5-g62q-jfr9", mountAt("/data/archive/.."), errcode.REQ006},
	{"CT-VOL-01", "GHSA-945r-hp2m-928m", extraMount(work.ID{10}, "/files"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-8r5w-vqjr-8c44", extraMount(work.ID{11}, "/data/compose"), errcode.REQ006},
	{"CT-VOL-01", "GHSA-ccp8-v65g-m526", func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
		in.Docker.Volumes[0].PinnedTargetID = work.ID{12}
	}, errcode.REQ006},
	{"CT-VOL-01", "GHSA-2xjq-p4xx-5x2p", func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
		in.Docker.Volumes[0].ClaimID = work.ID{}
	}, errcode.REQ006},
	{"CT-VOL-01", "GHSA-cj2c-9jx8-j427", func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
		for claim := range byte(16) {
			extraMount(work.ID{20 + claim}, "/files/"+string('a'+rune(claim)))(in, nil)
		}
	}, errcode.REQ006},
	{"CT-POL-01", "GHSA-jxxj-gmpx-h5rj", func(in *runtime.ResolvedPlacement, _ *runtime.Observation) {
		in.Docker.Repository = "registry.example.test/team/web:latest"
	}, errcode.RUN002},
	{"CT-POL-01", "GHSA-j395-3pqh-9r5g", func(_ *runtime.ResolvedPlacement, seen *runtime.Observation) {
		seen.Target.TargetID = work.ID{13}
	}, errcode.RUN002},
}
