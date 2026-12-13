// SPDX-License-Identifier: BSD-3-Clause
package main

const standardLimit = 10
const bulkLimit = 10

func policy(tier string) int {
	if tier == "bulk" {
		return bulkLimit
	}
	return standardLimit
}
