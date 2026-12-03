package paging

import "github.com/codename-dev/codename/internal/platform/errcode"

func Limit(size *int) (int, error) {
	if size == nil {
		return 50, nil
	}
	if *size < 1 || *size > 100 {
		return 0, errcode.REQ001
	}
	return *size, nil
}
