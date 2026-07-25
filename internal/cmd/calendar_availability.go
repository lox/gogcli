package cmd

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/api/calendar/v3"

	"github.com/steipete/gogcli/internal/outfmt"
	"github.com/steipete/gogcli/internal/ui"
)

const defaultCalendarAvailabilityMax = 2500

type CalendarAvailabilityCmd struct {
	CalendarIDs   string   `arg:"" optional:"" name:"calendarIds" help:"Comma-separated participant calendar IDs"`
	Cal           []string `name:"cal" help:"Participant calendar ID, name, or index (can be repeated)"`
	From          string   `name:"from" required:"" help:"Start time (RFC3339 with timezone, date, or relative: now, today, tomorrow, monday)"`
	To            string   `name:"to" required:"" help:"End time (RFC3339 with timezone, date, or relative: now, today, tomorrow, monday)"`
	EventCalendar string   `name:"event-calendar" help:"Calendar whose event details are included" default:"primary"`
	Max           int64    `name:"max" help:"Maximum detailed events per page" default:"2500"`
}

type calendarAvailabilityResult struct {
	TimeMin          string                               `json:"time_min"`
	TimeMax          string                               `json:"time_max"`
	EventCalendar    string                               `json:"event_calendar"`
	Events           []*calendar.Event                    `json:"events"`
	Calendars        map[string]calendar.FreeBusyCalendar `json:"calendars"`
	CalendarMetadata map[string]calendarAvailabilityMeta  `json:"calendar_metadata"`
	CalendarErrors   map[string]string                    `json:"calendar_errors,omitempty"`
}

type calendarAvailabilityMeta struct {
	ID       string `json:"id"`
	Timezone string `json:"timezone,omitempty"`
}

func (c *CalendarAvailabilityCmd) Run(ctx context.Context, flags *RootFlags) error {
	if c.Max <= 0 {
		return usage("max must be > 0")
	}
	_, svc, err := requireCalendarService(ctx, flags)
	if err != nil {
		return err
	}
	store, err := commandConfigStore(ctx)
	if err != nil {
		return err
	}
	participantInputs := append([]string{}, c.Cal...)
	participantInputs = append(participantInputs, splitCSV(c.CalendarIDs)...)
	if len(participantInputs) == 0 {
		participantInputs = []string{"primary"}
	}
	participantIDs, err := resolveCalendarIDs(ctx, store, svc, participantInputs)
	if err != nil {
		return err
	}
	eventCalendar, err := resolveCalendarSelector(ctx, store, svc, c.EventCalendar, true)
	if err != nil {
		return err
	}
	timeRange, err := ResolveTimeRange(ctx, svc, TimeRangeFlags{From: c.From, To: c.To})
	if err != nil {
		return err
	}
	from, to := timeRange.FormatRFC3339()

	result, err := fetchCalendarAvailability(ctx, svc, eventCalendar, participantIDs, from, to, c.Max)
	if err != nil {
		return err
	}
	for _, event := range result.Events {
		redactCalendarEventForOutput(ctx, event)
	}
	if outfmt.IsJSON(ctx) {
		return outfmt.WriteJSON(ctx, stdoutWriter(ctx), result)
	}
	u := ui.FromContext(ctx)
	u.Out().Linef("time_min\t%s", result.TimeMin)
	u.Out().Linef("time_max\t%s", result.TimeMax)
	u.Out().Linef("event_calendar\t%s", result.EventCalendar)
	u.Out().Linef("events\t%d", len(result.Events))
	u.Out().Linef("participant_calendars\t%d", len(result.Calendars))
	for id, message := range result.CalendarErrors {
		u.Err().Linef("calendar metadata unavailable for %s: %s", id, message)
	}

	return nil
}

func fetchCalendarAvailability(
	ctx context.Context,
	svc *calendar.Service,
	eventCalendar string,
	participantIDs []string,
	from string,
	to string,
	maxEvents int64,
) (calendarAvailabilityResult, error) {
	result := calendarAvailabilityResult{
		TimeMin:          from,
		TimeMax:          to,
		EventCalendar:    eventCalendar,
		Events:           []*calendar.Event{},
		Calendars:        map[string]calendar.FreeBusyCalendar{},
		CalendarMetadata: make(map[string]calendarAvailabilityMeta, len(participantIDs)),
		CalendarErrors:   map[string]string{},
	}
	call := calendarEventsListCall(ctx, svc, eventCalendar, from, to, maxEvents, "", "", "", "", nil, "")
	if err := call.Pages(ctx, func(page *calendar.Events) error {
		result.Events = append(result.Events, page.Items...)
		return nil
	}); err != nil {
		return result, fmt.Errorf("list planning events: %w", err)
	}

	request := &calendar.FreeBusyRequest{
		TimeMin: from,
		TimeMax: to,
		Items:   make([]*calendar.FreeBusyRequestItem, 0, len(participantIDs)),
	}
	for _, id := range participantIDs {
		request.Items = append(request.Items, &calendar.FreeBusyRequestItem{Id: id})
	}
	freeBusy, err := svc.Freebusy.Query(request).Context(ctx).Do()
	if err != nil {
		return result, fmt.Errorf("query participant free/busy: %w", err)
	}
	result.Calendars = freeBusy.Calendars

	for _, id := range participantIDs {
		metadata, metadataErr := svc.Calendars.Get(id).Context(ctx).Do()
		if metadataErr != nil {
			result.CalendarErrors[id] = strings.TrimSpace(metadataErr.Error())
			continue
		}
		result.CalendarMetadata[id] = calendarAvailabilityMeta{ID: metadata.Id, Timezone: metadata.TimeZone}
	}

	return result, nil
}
