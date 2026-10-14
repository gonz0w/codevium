// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"errors"

	"github.com/gonz0w/codevium/internal/source"
)

// Chunk is the admitted put-blob payload. Authentication, charter and request-wall
// checks belong to K02's command boundary, which must call this primitive in its
// authorized transaction. It is not exposed by the source-only CLI.
type Chunk struct {
	BlobID     string `json:"blob_id"`
	Bytes      []byte `json:"bytes_b64"`
	Final      bool   `json:"final"`
	Offset     int    `json:"offset"`
	TotalBytes int    `json:"total_bytes"`
}
type chunkReceipt struct {
	BlobID        string `json:"blob_id"`
	Complete      bool   `json:"complete"`
	ReceivedBytes int    `json:"received_bytes"`
}

func (s *Store) putChunk(tx *sql.Tx, principal, request string, c Chunk, now int64) ([]byte, error) {
	if !source.ValidID(request, 32) || !source.ValidID(c.BlobID, 64) || c.Bytes == nil || len(c.Bytes) > 32768 || c.TotalBytes < 0 || c.TotalBytes > source.MaxSourceBytes || c.Offset < 0 || c.Offset > c.TotalBytes || len(c.Bytes) > c.TotalBytes-c.Offset || c.Final != (c.Offset+len(c.Bytes) == c.TotalBytes) || len(c.Bytes) == 0 && c.TotalBytes != 0 {
		return nil, errors.New("invalid blob chunk")
	}
	body, e := source.Canonical(c)
	if e != nil {
		return nil, e
	}
	if len(body) > 65536 {
		return nil, errors.New("command byte limit")
	}
	digest := source.ID("request", body)
	var saved string
	var reply []byte
	var expires int64
	e = tx.QueryRow("SELECT body_digest,response,expires FROM requests WHERE principal=? AND objective_id=? AND request_id=?", principal, s.objective, request).Scan(&saved, &reply, &expires)
	if e == nil {
		if digest != saved {
			return nil, errors.New("request ID reused with changed payload")
		}
		if now >= expires {
			return nil, errors.New("request expired")
		}
		return reply, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	var existing []byte
	e = tx.QueryRow("SELECT bytes FROM blobs WHERE digest=?", c.BlobID).Scan(&existing)
	complete := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return nil, e
	}
	received := c.Offset + len(c.Bytes)
	if complete {
		if source.ID("blob", existing) != c.BlobID || len(existing) != c.TotalBytes || !bytes.Equal(existing[c.Offset:received], c.Bytes) {
			return nil, errors.New("complete blob mismatch")
		}
		received = c.TotalBytes
	} else if c.TotalBytes == 0 {
		if source.ID("blob", []byte{}) != c.BlobID {
			return nil, errors.New("empty blob digest mismatch")
		}
		if _, e = tx.Exec("INSERT INTO blobs VALUES(?,?)", c.BlobID, []byte{}); e != nil {
			return nil, e
		}
		complete = true
	} else {
		var total, offset int
		var expiry int64
		e = tx.QueryRow("SELECT total_bytes,received_bytes,expires FROM uploads WHERE principal=? AND objective_id=? AND blob_id=?", principal, s.objective, c.BlobID).Scan(&total, &offset, &expiry)
		if errors.Is(e, sql.ErrNoRows) {
			if c.Offset != 0 {
				return nil, errors.New("noncontiguous initial upload")
			}
			var allocated int
			if e = tx.QueryRow("SELECT (SELECT COALESCE(SUM(total_bytes),0) FROM uploads)+(SELECT COALESCE(SUM(length(bytes)),0) FROM blobs)").Scan(&allocated); e != nil {
				return nil, e
			}
			if allocated+c.TotalBytes > source.MaxSourceBytes {
				return nil, errors.New("source staging byte limit")
			}
			if _, e = tx.Exec("INSERT INTO uploads VALUES(?,?,?,?,0,?)", principal, s.objective, c.BlobID, c.TotalBytes, now+60); e != nil {
				return nil, e
			}
		} else if e != nil {
			return nil, e
		} else if now >= expiry || total != c.TotalBytes || offset != c.Offset {
			return nil, errors.New("upload expired or noncontiguous")
		}
		if _, e = tx.Exec("INSERT INTO upload_chunks VALUES(?,?,?,?,?)", principal, s.objective, c.BlobID, c.Offset, c.Bytes); e != nil {
			return nil, e
		}
		if _, e = tx.Exec("UPDATE uploads SET received_bytes=? WHERE principal=? AND objective_id=? AND blob_id=?", received, principal, s.objective, c.BlobID); e != nil {
			return nil, e
		}
		if c.Final {
			rows, e := tx.Query("SELECT offset,bytes FROM upload_chunks WHERE principal=? AND objective_id=? AND blob_id=? ORDER BY offset", principal, s.objective, c.BlobID)
			if e != nil {
				return nil, e
			}
			data := make([]byte, 0, c.TotalBytes)
			for rows.Next() {
				var offset int
				var b []byte
				if e = rows.Scan(&offset, &b); e != nil {
					rows.Close()
					return nil, e
				}
				if offset != len(data) || len(data)+len(b) > c.TotalBytes {
					rows.Close()
					return nil, errors.New("corrupt upload sequence")
				}
				data = append(data, b...)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return nil, e
			}
			if len(data) != c.TotalBytes || source.ID("blob", data) != c.BlobID {
				return nil, errors.New("final blob digest mismatch")
			}
			if _, e = tx.Exec("INSERT INTO blobs VALUES(?,?)", c.BlobID, data); e != nil {
				return nil, e
			}
			if _, e = tx.Exec("DELETE FROM upload_chunks WHERE principal=? AND objective_id=? AND blob_id=?", principal, s.objective, c.BlobID); e != nil {
				return nil, e
			}
			if _, e = tx.Exec("DELETE FROM uploads WHERE principal=? AND objective_id=? AND blob_id=?", principal, s.objective, c.BlobID); e != nil {
				return nil, e
			}
			complete = true
		}
	}
	reply, e = source.Canonical(chunkReceipt{c.BlobID, complete, received})
	if e != nil {
		return nil, e
	}
	_, e = tx.Exec("INSERT INTO requests VALUES(?,?,?,?,?,200,?,?)", principal, s.objective, request, digest, reply, now, now+60)
	return reply, e
}
