//go:build integration && linux && cpperformance

package postgres_test

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type cpProcRow struct {
	name   string
	parent int
	rssKiB int64
}

func readCPProc(root *os.Root) (map[int]cpProcRow, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	rows := make(map[int]cpProcRow)
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || !entry.IsDir() {
			continue
		}
		status, err := root.ReadFile(entry.Name() + "/status")
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rows[pid] = cpProcStatus(string(status))
	}
	return rows, nil
}

func cpProcStatus(status string) (row cpProcRow) {
	for line := range strings.SplitSeq(status, "\n") {
		key, value, _ := strings.Cut(line, ":")
		switch key {
		case "Name":
			row.name = strings.TrimSpace(value)
		case "PPid":
			row.parent, _ = strconv.Atoi(strings.TrimSpace(value))
		case "VmRSS":
			row.rssKiB, _ = cpProcMemory(value)
		}
	}
	return row
}

func cpProcMemory(value string) (int64, error) {
	number, unit, ok := strings.Cut(strings.TrimSpace(value), " ")
	if !ok || strings.TrimSpace(unit) != "kB" {
		return 0, fmt.Errorf("invalid procfs memory counter")
	}
	return strconv.ParseInt(number, 10, 64)
}

func cpProcessTree(rows map[int]cpProcRow, root int) []int {
	children := make(map[int][]int)
	for pid, row := range rows {
		children[row.parent] = append(children[row.parent], pid)
	}
	tree := []int{root}
	seen := map[int]bool{root: true}
	for i := 0; i < len(tree); i++ {
		for _, child := range children[tree[i]] {
			if !seen[child] {
				seen[child] = true
				tree = append(tree, child)
			}
		}
	}
	return tree
}

func cpProcPSS(root *os.Root, pid int) (int64, error) {
	data, err := root.ReadFile(strconv.Itoa(pid) + "/smaps_rollup")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "Pss:"); ok {
			return cpProcMemory(value)
		}
	}
	return 0, fmt.Errorf("Pss missing for PID %d", pid)
}

func cpPostgresRSS(rows map[int]cpProcRow, root int) int64 {
	var total int64
	for _, pid := range cpProcessTree(rows, root) {
		if rows[pid].name == "postgres" {
			total += rows[pid].rssKiB
		}
	}
	return total
}
