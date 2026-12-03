package paging

import "github.com/codename-dev/codename/internal/platform/errcode"

func Limit(size *int) (int32, error) {
	if size == nil {
		return 50, nil
	}
	value := *size
	if value < 1 || value > 100 {
		return 0, errcode.REQ001
	}
	return int32(value), nil
}
