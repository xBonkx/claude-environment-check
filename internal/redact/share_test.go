package redact

import (
	"claude-environment-check/internal/model"
	"strings"
	"testing"
)

func TestShareOmitsPrivateFieldsButKeepsDNSFailure(t *testing.T) {
	r := model.Report{Platform: model.Platform{Hostname: "private-system"}, Checks: []model.Check{{ID: "dns.consistency", Status: model.Warn, Summary: "sk-private-example", Evidence: map[string]any{"rows": []any{map[string]any{"resolver": "quad9", "record_type": "AAAA", "status": "timeout", "error": "private-system (192.168.1.2)", "answers": []string{"192.168.1.2"}}}}}}}
	b, err := ShareJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"private-system", "192.168.1.2", "sk-private-example"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("shared private value")
		}
	}
	for _, s := range []string{"quad9", "AAAA", "timeout"} {
		if !strings.Contains(string(b), s) {
			t.Fatalf("lost evidence %s", s)
		}
	}
}

func TestShareDesktopPresenceKeepsOnlyBooleans(t *testing.T) {
 r := model.Report{Checks: []model.Check{{ID: "desktop.presence", Status: model.Pass, Evidence: map[string]any{"desktop_process_checked": true, "desktop_process_found": true, "desktop_file_checked": false, "desktop_file_found": false, "path": "private-path", "pid": 42}}}}
 b, err := ShareJSON(r)
 if err != nil { t.Fatal(err) }
 for _, s := range []string{"desktop.presence", "desktop_process_found", "desktop_file_found"} { if !strings.Contains(string(b), s) { t.Fatalf("missing %s", s) } }
 for _, s := range []string{"private-path", "\"pid\""} { if strings.Contains(string(b), s) { t.Fatalf("unexpected private field %s", s) } }
}
