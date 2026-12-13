// SPDX-License-Identifier: BSD-3-Clause

// Package toolchain identifies compilers used in signed build evidence.
package toolchain

const Current = "go1.27.5"

// Historical identifies previously issued build evidence. New builds and
// execution still require Current.
func Historical(version string) bool {
	return version == "go1.27.2" || version == "go1.27.4"
}
