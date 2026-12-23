//go:build go1.27

package vectorgen_test

import (
	"strings"
	"testing"

	"github.com/c2sp/wycheproof/vectorgen"
)

func TestLintFlagsDescribedInNotes(t *testing.T) {
	const macFile = `{
  "algorithm": "HMACSHA256",
  "schema": "mac_test_schema_v1.json",
  "header": ["lint flag test"],
  "notes": {
    "Described": {"bugType": "BASIC", "description": "A described flag."}
  },
  "numberOfTests": 1,
  "testGroups": [
    {
      "type": "MacTest",
      "source": {"name": "test/lint", "version": "1"},
      "keySize": 256,
      "tagSize": 256,
      "tests": [
        {"tcId": 1, "comment": "", "flags": [FLAGS], "key": "", "msg": "", "tag": "", "result": "valid"}
      ]
    }
  ]
}`

	for _, tc := range []struct {
		name    string
		flags   string
		wantErr string
	}{
		{"unused note", ``, ""},
		{"described", `"Described"`, ""},
		{"undescribed", `"Described", "Missing"`, `tcId 1 uses flag "Missing"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := vectorgen.LintBytes([]byte(strings.Replace(macFile, "FLAGS", tc.flags, 1)), nil)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got error %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}
