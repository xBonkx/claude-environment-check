package scanner

import (
	"encoding/json"
	"testing"
)

func TestPublicGeoTimezone(t *testing.T) {
	for _, tc := range []struct {
		raw, want string
	}{
		{`"Europe/Berlin"`, "Europe/Berlin"},
		{`{"id":"America/New_York","utc":"+01:00"}`, "America/New_York"},
		{`"UTC"`, "UTC"},
		{`{"id":"../../etc/passwd"}`, ""},
		{`{"id":"bad time zone"}`, ""},
		{`{"id":"+03:00"}`, ""},
		{`null`, ""},
		{`{}`, ""},
		{`42`, ""},
	} {
		if got := publicGeoTimezone(json.RawMessage(tc.raw)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.raw, got, tc.want)
		}
	}
}
