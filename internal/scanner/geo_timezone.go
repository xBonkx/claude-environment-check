package scanner

import (
	"encoding/json"
	"strings"
)

// Metadata only. Never use an IP geolocation response to modify OS settings.
func publicGeoTimezone(raw json.RawMessage) string {
	var name string
	if json.Unmarshal(raw, &name) != nil {
		var v struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &v) != nil {
			return ""
		}
		name = v.ID
	}
	if len(name) == 0 || len(name) > 80 || strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return ""
	}
	if name != "UTC" && name != "GMT" && !strings.Contains(name, "/") {
		return ""
	}
	for _, c := range name {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("/_+-", c)) {
			return ""
		}
	}
	// The frontend validates the IANA identifier with Intl before formatting.
	return name
}
