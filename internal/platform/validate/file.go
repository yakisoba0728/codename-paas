package validate

import "os"

// OpenRegular verifies that the path names the same regular file before and after opening.
func OpenRegular(root *os.Root, name string) (*os.File, os.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, os.ErrInvalid
	}
	return openVerified(root, name, before)
}

func openVerified(root *os.Root, name string, before os.FileInfo) (*os.File, os.FileInfo, error) {
	file, err := root.OpenFile(name, regularReadFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !os.SameFile(before, info) {
		_ = file.Close()
		return nil, nil, os.ErrInvalid
	}
	return file, info, nil
}
