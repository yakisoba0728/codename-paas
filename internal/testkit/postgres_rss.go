//go:build integration

package testkit

import (
	"context"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// PostgresVmRSSKiB sums VmRSS for postgres processes in the owned fixture.
// The observer connection is included, following the M0 measurement.
func PostgresVmRSSKiB(ctx context.Context, admin *pgx.Conn) (int64, error) {
	rows, err := admin.Query(ctx, `SELECT pg_read_file('/proc/' || process.pid || '/status', 0, 8192, true)
		FROM pg_ls_dir('/proc') AS process(pid)
		WHERE process.pid ~ '^[0-9]+$'
		  AND pg_read_file('/proc/' || process.pid || '/comm', 0, 64, true) = E'postgres\n'`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var total int64
	for rows.Next() {
		var status *string
		if err := rows.Scan(&status); err != nil {
			return 0, err
		}
		if status == nil {
			continue
		}
		for _, line := range strings.Split(*status, "\n") {
			if value, found := strings.CutPrefix(line, "VmRSS:"); found {
				kib, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(value, "kB")), 10, 64)
				if err != nil {
					return 0, err
				}
				total += kib
				break
			}
		}
	}
	return total, rows.Err()
}
