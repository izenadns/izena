package connection

import (
	"database/sql/driver"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

var registerFunctions = sync.OnceValue(func() error {
	return sqlite.RegisterDeterministicScalarFunction("izena_lower", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		if value, ok := args[0].(string); ok {
			return strings.ToLower(value), nil
		}
		return nil, nil
	})
})
