package mailqueue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bmailag/bmail/internal/queue"
)

// Queue subjects. Each message goes to the subject of its tenant; consumers
// subscribe to the wildcard.
const (
	InboundSubjects  = "mail.inbound.>"
	OutboundSubjects = "mail.outbound.>"
)

// InboundSubject is the subject an InboundMessage for tenantID goes to.
func InboundSubject(tenantID string) string { return "mail.inbound." + tenantID }

// OutboundSubject is the subject an OutboundMessage for tenantID goes to.
func OutboundSubject(tenantID string) string { return "mail.outbound." + tenantID }

// Publisher is the queue method producers need. *queue.QueueClient
// implements it.
type Publisher interface {
	Publish(ctx context.Context, subject string, data []byte) error
}

// PublishInbound queues m for the worker.
func PublishInbound(ctx context.Context, p Publisher, m *InboundMessage) error {
	return publish(ctx, p, InboundSubject(m.TenantID), m)
}

// PublishOutbound queues m for smtp-outbound.
func PublishOutbound(ctx context.Context, p Publisher, m *OutboundMessage) error {
	return publish(ctx, p, OutboundSubject(m.TenantID), m)
}

// ErrTooLarge means an encoded message is larger than production NATS
// accepts (queue.ProductionMaxPayload). Publishing is refused before NATS
// sees it: a staging server with a higher max_payload than JetStream can
// store would otherwise accept it and lose it (BMA-73).
var ErrTooLarge = errors.New("queue message larger than the production NATS max_payload")

// maxMessageSize leaves room under queue.ProductionMaxPayload for what the
// queue client and NATS add: signing and encryption overhead, and headers.
const maxMessageSize = queue.ProductionMaxPayload - 64<<10

func publish(ctx context.Context, p Publisher, subject string, m any) error {
	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal queue message: %w", err)
	}
	if len(data) > maxMessageSize {
		return &PublishError{Subject: subject, Size: len(data), Err: ErrTooLarge}
	}
	if err := p.Publish(ctx, subject, data); err != nil {
		return &PublishError{Subject: subject, Size: len(data), Err: err}
	}
	return nil
}

// PublishError is a failed publish. It carries the message size, so a
// failure from the NATS payload limit is diagnosable from the log alone.
type PublishError struct {
	Subject string
	Size    int // bytes of the encoded message
	Err     error
}

func (e *PublishError) Error() string {
	return fmt.Sprintf("publish to %s (payload=%d bytes): %v", e.Subject, e.Size, e.Err)
}

func (e *PublishError) Unwrap() error { return e.Err }

// PayloadSize returns the encoded size of the message a publish error is
// about, or 0 if err is not a PublishError.
func PayloadSize(err error) int {
	var pe *PublishError
	if errors.As(err, &pe) {
		return pe.Size
	}
	return 0
}
