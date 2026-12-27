// SPDX-License-Identifier: BSD-3-Clause
//go:build !linux

package server

import (
	"testing"
	"time"
)

func prepareCompilerLoss(t *testing.T) { t.Fatal("compiler loss requires an owned Linux lab") }
func interruptCompiler(t *testing.T, _ *batchWorker) (time.Time, int64) {
	t.Fatal("compiler loss requires an owned Linux lab")
	return time.Time{}, 0
}
