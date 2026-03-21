package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"ipcaster/internal/output"
)

// InitDB creates the necessary schema in the SQLite database
func InitDB(dbPath string) error {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	schema := `
	CREATE TABLE IF NOT EXISTS scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		target TEXT NOT NULL,
		result_json TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_target ON scans(target);
	CREATE INDEX IF NOT EXISTS idx_timestamp ON scans(timestamp);
	`
	_, err = db.Exec(schema)
	return err
}

// SaveResult serializes the Result struct to JSON and saves it
func SaveResult(dbPath string, target string, result *output.Result) error {
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	jsonData, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("failed to serialize result: %w", err)
	}

	stmt, err := db.Prepare("INSERT INTO scans(timestamp, target, result_json) VALUES(?, ?, ?)")
	if err != nil {
		return err
	}
	defer stmt.Close()

	_, err = stmt.Exec(time.Now(), target, string(jsonData))
	return err
}
