// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
)

func decodeExact(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	b, err := source.Canonical(dst)
	if err != nil || !bytes.Equal(b, raw) {
		return errors.New("noncanonical or missing fields")
	}
	return nil
}
