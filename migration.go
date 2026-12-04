package fortify

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// TwoFactorColumnsMigration adds the two-factor columns to the users table:
// two_factor_secret, two_factor_recovery_codes, and two_factor_confirmed_at.
// Fortify registers it when two-factor authentication is on, under Fortify's
// own migration name, so it runs after the users table's migration. It skips
// columns the table already has, such as in a database that Laravel's
// Fortify migrated.
var TwoFactorColumnsMigration = db.Migration{
	Name: "2014_10_12_200000_add_two_factor_columns_to_users_table",
	Run:  addTwoFactorColumns,
}

func addTwoFactorColumns(ctx context.Context) error {
	add := map[string]bool{}
	for _, column := range []string{"two_factor_secret", "two_factor_recovery_codes", "two_factor_confirmed_at"} {
		has, err := schema.HasColumn(ctx, "users", column)
		if err != nil {
			return err
		}
		add[column] = !has
	}

	return schema.Alter(ctx, "users", func(table *db.Blueprint) {
		if add["two_factor_secret"] {
			table.Text("two_factor_secret").Nullable()
		}
		if add["two_factor_recovery_codes"] {
			table.Text("two_factor_recovery_codes").Nullable()
		}
		if add["two_factor_confirmed_at"] {
			table.Timestamp("two_factor_confirmed_at").Nullable()
		}
	})
}
