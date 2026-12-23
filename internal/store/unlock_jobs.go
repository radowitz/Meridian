package store

import "database/sql"

const UnlockJobsKey = "unlock_jobs"

// Keep the revision in SQLite so every write path, including writes through
// a different connection and deletes, invalidates an in-memory summary.
func initUnlockJobRevision(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`
		CREATE TABLE IF NOT EXISTS unlock_jobs_revision (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			revision INTEGER NOT NULL
		);
		INSERT OR IGNORE INTO unlock_jobs_revision (id, revision) VALUES (1, 0);
		CREATE TRIGGER IF NOT EXISTS unlock_jobs_insert AFTER INSERT ON kv
		WHEN NEW.key = 'unlock_jobs' BEGIN
			UPDATE unlock_jobs_revision SET revision = revision + 1 WHERE id = 1;
		END;
		CREATE TRIGGER IF NOT EXISTS unlock_jobs_update AFTER UPDATE ON kv
		WHEN OLD.key = 'unlock_jobs' OR NEW.key = 'unlock_jobs' BEGIN
			UPDATE unlock_jobs_revision SET revision = revision + 1 WHERE id = 1;
		END;
		CREATE TRIGGER IF NOT EXISTS unlock_jobs_delete AFTER DELETE ON kv
		WHEN OLD.key = 'unlock_jobs' BEGIN
			UPDATE unlock_jobs_revision SET revision = revision + 1 WHERE id = 1;
		END;
	`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// UnlockJobsSince reads one consistent snapshot. It fetches the history
// only when its revision differs from known. A missing history is empty.
func (s *Store) UnlockJobsSince(known int64) (revision int64, raw string, err error) {
	err = s.db.QueryRow(`
		SELECT revision, CASE WHEN revision = ? THEN ''
			ELSE COALESCE((SELECT value FROM kv WHERE key = ?), '') END
		FROM unlock_jobs_revision WHERE id = 1
	`, known, UnlockJobsKey).Scan(&revision, &raw)
	return revision, raw, err
}

// PutUnlockJobs returns the revision of the committed history so the caller
// can publish its projection without decoding the document it just wrote.
func (s *Store) PutUnlockJobs(raw string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(putKV, UnlockJobsKey, raw); err != nil {
		return 0, err
	}
	var revision int64
	if err := tx.QueryRow(`SELECT revision FROM unlock_jobs_revision WHERE id = 1`).Scan(&revision); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revision, nil
}
