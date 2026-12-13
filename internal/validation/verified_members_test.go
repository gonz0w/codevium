// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"reflect"
	"strings"
	"testing"
)

func TestVerifyMembersMatchesTheExactSignedSetWithoutMutation(t *testing.T) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, test := range []struct {
		name             string
		signed, expected []string
		valid            bool
	}{
		{"pair", []string{a, b}, []string{a, b}, true},
		{"caller order", []string{a, b}, []string{b, a}, true},
		{"repair", []string{c}, []string{c}, true},
		{"partial", []string{a, b}, []string{a}, false},
		{"unrelated", []string{a, b}, []string{a, c}, false},
		{"caller duplicate", []string{a, b}, []string{a, a}, false},
		{"caller empty", []string{a}, nil, false},
		{"caller invalid", []string{a}, []string{"invalid"}, false},
		{"caller uppercase", []string{a}, []string{strings.ToUpper(a)}, false},
		{"caller too many", []string{a, b, c}, []string{a, b, c}, false},
		{"signed unsorted", []string{b, a}, []string{a, b}, false},
		{"signed duplicate", []string{a, a}, []string{a, a}, false},
		{"signed empty", nil, []string{a}, false},
		{"signed invalid", []string{"invalid"}, []string{a}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			originalSigned := append([]string(nil), test.signed...)
			originalExpected := append([]string(nil), test.expected...)
			err := (Predicate{Members: test.signed}).VerifyMembers(test.expected)
			if (err == nil) != test.valid {
				t.Fatalf("VerifyMembers valid=%v: %v", test.valid, err)
			}
			if !reflect.DeepEqual(originalSigned, test.signed) || !reflect.DeepEqual(originalExpected, test.expected) {
				t.Fatal("verification changed caller or signed member order")
			}
		})
	}
}
