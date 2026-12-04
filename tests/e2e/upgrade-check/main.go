// Command upgrade-check confirms, for run-upgrade.sh, that the previous
// release refused the database because of a migration marked as breaking
// older versions: it exits 0 when schema_migrations records version N with
// breaks_older = 1 in the SQLite database at PATH.
//
//	go run ./tests/e2e/upgrade-check PATH N
package main

import (
	"database/sql"
	"fmt"
	"os"
	"strconv"

	_ "modernc.org/sqlite"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: upgrade-check PATH N")
		os.Exit(2)
	}
	n, err := strconv.ParseInt(os.Args[2], 10, 64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "upgrade-check: N must be a number")
		os.Exit(2)
	}
	db, err := sql.Open("sqlite", os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "upgrade-check:", err)
		os.Exit(1)
	}
	defer db.Close()
	var breaks int
	if err := db.QueryRow("SELECT breaks_older FROM schema_migrations WHERE version = ?", n).Scan(&breaks); err != nil || breaks != 1 {
		fmt.Fprintf(os.Stderr, "upgrade-check: migration %d is not recorded as breaking older versions (%v)\n", n, err)
		os.Exit(1)
	}
	fmt.Printf("upgrade-check: migration %d breaks older versions, as recorded\n", n)
}
