package users

import (
	"context"
	"fmt"
	"strings"
)

// AppendEventParams describes one audit event to append.
type AppendEventParams struct {
	UserID string
	Kind   EventKind
	Actor  string
	Detail []byte
}

// AppendEvent appends one audit event and returns the stored row.
func (s *Store) AppendEvent(ctx context.Context, params AppendEventParams) (UserEvent, error) {
	userID := strings.TrimSpace(params.UserID)
	kind := strings.TrimSpace(string(params.Kind))
	if userID == "" || kind == "" {
		return UserEvent{}, ErrInvalidEvent
	}
	detail := params.Detail
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	if !validEventDetail(detail) {
		return UserEvent{}, ErrInvalidEvent
	}
	event, err := s.q.AppendUserEvent(ctx, AppendUserEventParams{
		UserID: userID,
		Kind:   kind,
		Actor:  params.Actor,
		Detail: detail,
	})
	if err != nil {
		return UserEvent{}, fmt.Errorf("users: append event: %w", err)
	}
	return event, nil
}

// ListEventsByUser returns the user's audit events in append order.
func (s *Store) ListEventsByUser(ctx context.Context, userID string) ([]UserEvent, error) {
	events, err := s.q.ListUserEvents(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("users: list events for %q: %w", userID, err)
	}
	return events, nil
}
