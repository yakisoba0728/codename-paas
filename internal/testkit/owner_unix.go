//go:build unix

package testkit

import (
	"os"
	"reflect"
	"testing"
)

type fileInfoWithOwner struct {
	os.FileInfo
	stat any
}

func (info fileInfoWithOwner) Sys() any { return info.stat }

// FileInfoWithOwner copies native stat metadata so a test can simulate a foreign
// owner without changing filesystem ownership or requiring root.
func FileInfoWithOwner(t testing.TB, info os.FileInfo, uid uint32) os.FileInfo {
	t.Helper()
	native := reflect.ValueOf(info.Sys())
	if native.Kind() != reflect.Pointer || native.IsNil() || native.Elem().Kind() != reflect.Struct {
		t.Fatal("fixture file has no native stat metadata")
	}
	stat := reflect.New(native.Elem().Type())
	stat.Elem().Set(native.Elem())
	owner := stat.Elem().FieldByName("Uid")
	if !owner.CanSet() || owner.Kind() != reflect.Uint32 {
		t.Fatal("fixture stat has no native UID")
	}
	owner.SetUint(uint64(uid))
	return fileInfoWithOwner{FileInfo: info, stat: stat.Interface()}
}
