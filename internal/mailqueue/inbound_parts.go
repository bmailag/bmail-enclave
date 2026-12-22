package mailqueue

import (
	"context"
	"errors"
	"sort"
)

// InlineLimit is the most encrypted content, in bytes, an InboundMessage
// carries inline: the body, the raw copy and the attachments together. A
// message with more stores its largest parts as temporary blobs and carries
// references (BMA-81). The queue message then stays far below every NATS
// payload limit whatever the size of the email, and ordinary mail still
// goes through without touching blob storage.
const InlineLimit = 512 << 10

// ErrNoPartStore means a message refers to stored parts but the consumer
// has no blob storage to fetch them from.
var ErrNoPartStore = errors.New("message has stored parts but no part store is configured")

// MaxStoredParts is the most parts SpillInbound stores for one message. It
// bounds the uploads a crafted email with thousands of tiny attachments can
// cause; such an email then fits the queue or is refused as too large. Real
// mail with hundreds of attachments still fits: after the raw copy and the
// 249 largest attachments are stored, the rest of a 37 MiB email is small.
const MaxStoredParts = 250

// SpillInbound moves parts of m to temporary blobs when its inline content
// exceeds InlineLimit: the largest first (the raw copy, big attachments,
// the body if it is big), until the rest fits the limit or MaxStoredParts
// are stored. Small parts and an ordinary body stay inline. It returns the
// keys it stored, for DeleteParts if the message is never published. On
// error m is unchanged and nothing it stored is left behind.
//
// With a nil ps nothing moves and the message travels inline, as before
// blob parts existed; a message that is then too large fails to publish.
func SpillInbound(ctx context.Context, ps PartStore, m *InboundMessage) ([]string, error) {
	if ps == nil || inlineSize(m) <= InlineLimit {
		return nil, nil
	}
	// Each part that could move: its bytes, and how to swap them for a
	// reference.
	type move struct {
		data []byte
		swap func(*BlobRef)
	}
	var cands []move
	if len(m.EncryptedRawBody) > 0 {
		cands = append(cands, move{m.EncryptedRawBody, func(r *BlobRef) { m.EncryptedRawBodyRef, m.EncryptedRawBody = r, nil }})
	}
	if len(m.EncryptedBody) > 0 {
		cands = append(cands, move{m.EncryptedBody, func(r *BlobRef) { m.EncryptedBodyRef, m.EncryptedBody = r, nil }})
	}
	for i := range m.EncryptedAttachments {
		a := &m.EncryptedAttachments[i]
		if len(a.EncryptedData) > 0 {
			cands = append(cands, move{a.EncryptedData, func(r *BlobRef) { a.EncryptedDataRef, a.EncryptedData = r, nil }})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return len(cands[i].data) > len(cands[j].data) })
	inline := inlineSize(m)
	var moves []move
	for _, c := range cands {
		if inline <= InlineLimit || len(moves) == MaxStoredParts {
			break
		}
		moves = append(moves, c)
		inline -= len(c.data)
	}

	refs := make([]*BlobRef, 0, len(moves))
	keys := make([]string, 0, len(moves))
	for _, mv := range moves {
		ref, err := PutPart(ctx, ps, mv.data)
		if err != nil {
			DeleteParts(ctx, ps, keys)
			return nil, err
		}
		refs = append(refs, ref)
		keys = append(keys, ref.Key)
	}
	for i, mv := range moves {
		mv.swap(refs[i])
	}
	return keys, nil
}

func inlineSize(m *InboundMessage) int {
	n := len(m.EncryptedBody) + len(m.EncryptedRawBody)
	for _, a := range m.EncryptedAttachments {
		n += len(a.EncryptedData)
	}
	return n
}

// HasStoredParts reports whether m refers to parts in blob storage.
func HasStoredParts(m *InboundMessage) bool {
	if m.EncryptedBodyRef != nil || m.EncryptedRawBodyRef != nil {
		return true
	}
	for _, a := range m.EncryptedAttachments {
		if a.EncryptedDataRef != nil {
			return true
		}
	}
	return false
}

// FillInbound downloads the stored parts m refers to, checks them, and puts
// them back inline, so the consumer handles m as if it had arrived whole.
// It does not delete the parts: a group message shares them between members,
// and the sweeper removes them after TempPartMaxAge. A part that does not
// match its reference returns an error wrapping ErrPartCorrupt.
func FillInbound(ctx context.Context, ps PartStore, m *InboundMessage) error {
	if !HasStoredParts(m) {
		return nil
	}
	if ps == nil {
		return ErrNoPartStore
	}
	if m.EncryptedBodyRef != nil {
		data, err := GetPart(ctx, ps, m.EncryptedBodyRef)
		if err != nil {
			return err
		}
		m.EncryptedBody, m.EncryptedBodyRef = data, nil
	}
	if m.EncryptedRawBodyRef != nil {
		data, err := GetPart(ctx, ps, m.EncryptedRawBodyRef)
		if err != nil {
			return err
		}
		m.EncryptedRawBody, m.EncryptedRawBodyRef = data, nil
	}
	for i := range m.EncryptedAttachments {
		a := &m.EncryptedAttachments[i]
		if a.EncryptedDataRef == nil {
			continue
		}
		data, err := GetPart(ctx, ps, a.EncryptedDataRef)
		if err != nil {
			return err
		}
		a.EncryptedData, a.EncryptedDataRef = data, nil
	}
	return nil
}
