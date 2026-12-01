package scanner

import (
	"claude-environment-check/internal/model"
	"testing"
)

func TestDesktopObservationIsNotAccountOrNetworkEvidence(t *testing.T) {
	for _, tc := range []struct {
		o desktopObservation
		want model.Status
		observed bool
	}{
		{desktopObservation{}, model.Unknown, false},
		{desktopObservation{processChecked: true}, model.Unknown, true},
		{desktopObservation{fileChecked: true}, model.Unknown, true},
		{desktopObservation{processChecked: true, processFound: true}, model.Pass, true},
		{desktopObservation{fileChecked: true, fileFound: true}, model.Pass, true},
	} {
		c := desktopResult(tc.o)
		if c.ID != "desktop.presence" || c.Status != tc.want || c.Observed != tc.observed || c.Weight != 0 || len(c.Evidence) != 4 {
			t.Fatalf("unexpected desktop observation: %+v", c)
		}
	}
}
