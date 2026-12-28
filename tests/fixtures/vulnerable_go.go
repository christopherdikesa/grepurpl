package main
import (
    "database/sql"
    "os/exec"
)
func vulnerable(db *sql.DB, input string) {
    db.Query("SELECT * FROM users WHERE name='" + input + "'")
    exec.Command("sh", "-c", "echo " + input)
}
