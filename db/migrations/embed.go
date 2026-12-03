// Package migrations embeds this release's goose migrations. The installation
// migration executor applies only these (D-058 R6DV-008).
package migrations

import "embed"

//go:embed *.sql
var Files embed.FS
