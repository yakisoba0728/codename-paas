package db

import _ "embed"

//go:embed roles.sql
var InstallRoles string

//go:embed database-access.sql
var InstallDatabaseAccess string

//go:embed new-install-schemas.sql
var InstallSchemas string

//go:embed river-access.sql
var InstallRiverAccess string
