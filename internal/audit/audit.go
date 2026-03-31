package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Decision represents a single gate decision persisted to the audit log.
type Decision struct {
	ID             string          `json:"decision_id"`
	Timestamp      time.Time       `json:"timestamp"`
	ImageRef       string          `json:"image_ref"`
	ImageDigest    string          `json:"image_digest"`
	TargetEnv      string          `json:"target_env"`
	Requester      string          `json:"requester"`
	Approved       bool            `json:"approved"`
	DenyReasons    []string        `json:"deny_reasons,omitempty"`
	Evidence       json.RawMessage `json:"evidence"`
	PolicyVersion  string          `json:"policy_version"`
	WorkflowRunURL string          `json:"workflow_run_url,omitempty"`
	CommitSHA      string          `json:"commit_sha,omitempty"`
}

// Writer manages the SQLite audit database.
type Writer struct {
	db *sql.DB
}

// New opens (or creates) the SQLite audit database.
func New(dbPath string) (*Writer, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal=WAL&_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("failed to open audit database: %v", err)
	}

	w := &Writer{db: db}
	if err := w.migrate(); err != nil {
		return nil, fmt.Errorf("database migration failed: %v", err)
	}
	return w, nil
}

func (w *Writer) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS decisions (
		id TEXT PRIMARY KEY,
		timestamp TEXT NOT NULL,
		image_ref TEXT NOT NULL,
		image_digest TEXT NOT NULL,
		target_env TEXT NOT NULL,
		requester TEXT NOT NULL,
		approved INTEGER NOT NULL,
		deny_reasons TEXT,
		evidence TEXT,
		policy_version TEXT,
		workflow_run_url TEXT,
		commit_sha TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_decisions_timestamp ON decisions(timestamp DESC);
	CREATE INDEX IF NOT EXISTS idx_decisions_image ON decisions(image_digest);
	CREATE INDEX IF NOT EXISTS idx_decisions_approved ON decisions(approved);
	`
	_, err := w.db.Exec(schema)
	return err
}

// Write persists a decision to the audit log.
func (w *Writer) Write(d *Decision) error {
	denyReasonsJSON, _ := json.Marshal(d.DenyReasons)
	_, err := w.db.Exec(`
		INSERT INTO decisions (id, timestamp, image_ref, image_digest, target_env, requester, approved, deny_reasons, evidence, policy_version, workflow_run_url, commit_sha)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		d.ID,
		d.Timestamp.UTC().Format(time.RFC3339),
		d.ImageRef,
		d.ImageDigest,
		d.TargetEnv,
		d.Requester,
		boolToInt(d.Approved),
		string(denyReasonsJSON),
		string(d.Evidence),
		d.PolicyVersion,
		d.WorkflowRunURL,
		d.CommitSHA,
	)
	if err != nil {
		return fmt.Errorf("failed to write audit decision: %v", err)
	}
	return nil
}

// QueryOptions for filtering audit log reads.
type QueryOptions struct {
	Limit       int
	Approved    *bool
	ImageDigest string
	Env         string
}

// List reads decisions from the audit log.
func (w *Writer) List(opts QueryOptions) ([]*Decision, error) {
	if opts.Limit <= 0 {
		opts.Limit = 50
	}

	query := "SELECT id, timestamp, image_ref, image_digest, target_env, requester, approved, deny_reasons, evidence, policy_version, workflow_run_url, commit_sha FROM decisions WHERE 1=1"
	args := []interface{}{}

	if opts.Approved != nil {
		query += " AND approved = ?"
		args = append(args, boolToInt(*opts.Approved))
	}
	if opts.ImageDigest != "" {
		query += " AND image_digest = ?"
		args = append(args, opts.ImageDigest)
	}
	if opts.Env != "" {
		query += " AND target_env = ?"
		args = append(args, opts.Env)
	}

	query += " ORDER BY timestamp DESC LIMIT ?"
	args = append(args, opts.Limit)

	rows, err := w.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query audit log: %v", err)
	}
	defer rows.Close()

	var decisions []*Decision
	for rows.Next() {
		d := &Decision{}
		var timestamp string
		var approved int
		var denyReasonsJSON, evidenceJSON string
		err := rows.Scan(
			&d.ID, &timestamp, &d.ImageRef, &d.ImageDigest, &d.TargetEnv,
			&d.Requester, &approved, &denyReasonsJSON, &evidenceJSON,
			&d.PolicyVersion, &d.WorkflowRunURL, &d.CommitSHA,
		)
		if err != nil {
			return nil, err
		}
		d.Timestamp, _ = time.Parse(time.RFC3339, timestamp)
		d.Approved = approved == 1
		json.Unmarshal([]byte(denyReasonsJSON), &d.DenyReasons)
		d.Evidence = json.RawMessage(evidenceJSON)
		decisions = append(decisions, d)
	}
	return decisions, rows.Err()
}

// Stats returns summary statistics.
func (w *Writer) Stats() (map[string]interface{}, error) {
	row := w.db.QueryRow("SELECT COUNT(*), SUM(CASE WHEN approved=1 THEN 1 ELSE 0 END), SUM(CASE WHEN approved=0 THEN 1 ELSE 0 END) FROM decisions")
	var total, approved, denied int
	if err := row.Scan(&total, &approved, &denied); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"total":    total,
		"approved": approved,
		"denied":   denied,
	}, nil
}

func (w *Writer) Close() error {
	return w.db.Close()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
