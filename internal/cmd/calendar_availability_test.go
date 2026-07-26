package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestFetchCalendarAvailabilityCombinesPlanningData(t *testing.T) {
	svc, closeServer := newCalendarServiceForTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/calendars/primary/events"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []map[string]any{{
					"id":      "event-1",
					"summary": "Planning",
					"start":   map[string]any{"dateTime": "2026-08-01T10:00:00Z"},
					"end":     map[string]any{"dateTime": "2026-08-01T11:00:00Z"},
				}},
			})
		case r.URL.Path == "/freeBusy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"calendars": map[string]any{
					"person@example.com": map[string]any{
						"busy": []map[string]any{{
							"start": "2026-08-01T12:00:00Z",
							"end":   "2026-08-01T13:00:00Z",
						}},
					},
				},
			})
		case strings.Contains(r.URL.Path, "/calendars/person@example.com"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "person@example.com",
				"timeZone": "Australia/Sydney",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer closeServer()

	result, err := fetchCalendarAvailability(
		context.Background(),
		svc,
		"primary",
		[]string{"person@example.com"},
		"2026-08-01T00:00:00Z",
		"2026-08-02T00:00:00Z",
		defaultCalendarAvailabilityMax,
	)
	if err != nil {
		t.Fatalf("fetchCalendarAvailability: %v", err)
	}
	if len(result.Events) != 1 || result.Events[0].Id != "event-1" {
		t.Fatalf("events = %#v", result.Events)
	}
	if len(result.Calendars["person@example.com"].Busy) != 1 {
		t.Fatalf("freebusy = %#v", result.Calendars)
	}
	if result.CalendarMetadata["person@example.com"].Timezone != "Australia/Sydney" {
		t.Fatalf("metadata = %#v", result.CalendarMetadata)
	}
}
