// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"database/sql"
	"errors"

	"github.com/gonz0w/codevium/internal/source"
)

// advanceHead is the storage primitive for K04's governing acceptance transaction.
// It is deliberately absent from the CLI: a source proposal grants no promotion
// authority. The caller must recheck current governing evidence in this SAME tx.
func (s *Store) advanceHead(tx *sql.Tx, expected *string, next string) error {
	revision, e := loadRevision(tx, next, s.objective)
	if e != nil {
		return e
	}
	tree, _, e := loadTree(tx, revision.TreeID)
	if e != nil {
		return e
	}
	if e = validateRevision(tx, revision, tree, s.objective); e != nil {
		return e
	}
	result, e := tx.Exec("UPDATE objectives SET accepted_revision=?,version=version+1 WHERE id=? AND accepted_revision IS ?", next, s.objective, nullID(expected))
	if e != nil {
		return e
	}
	n, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return ErrConflict
	}
	body, e := source.Canonical(struct {
		Previous *string `json:"previous"`
		Revision string  `json:"revision"`
	}{expected, next})
	if e != nil {
		return e
	}
	if _, e = tx.Exec("INSERT INTO events(objective_id,kind,body,created) VALUES(?,'source-accepted',?,0)", s.objective, body); e != nil {
		return e
	}
	return nil
}
func (s *Store) Head() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return "", ErrClosed
	}
	var id sql.NullString
	if e := s.db.QueryRow("SELECT accepted_revision FROM objectives WHERE id=?", s.objective).Scan(&id); e != nil {
		return "", e
	}
	if !id.Valid {
		return "", errors.New("no governed source accepted")
	}
	if _, e := loadRevision(s.db, id.String, s.objective); e != nil {
		return "", e
	}
	return id.String, nil
}
