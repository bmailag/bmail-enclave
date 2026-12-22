package mailqueue

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bmailag/bmail/internal/queue"
)

// PartStore is the blob storage a producer or consumer uses for the parts of
// a queue message that travel outside the message. *storage.BlobStore
// implements it.
type PartStore interface {
	UploadShared(ctx context.Context, tenantID, attachmentID uuid.UUID, data []byte) (string, error)
	DownloadSharedStream(ctx context.Context, blobRef string) (io.ReadCloser, int64, error)
	Delete(ctx context.Context, blobRef string) error
}

// Temporary parts all live under one key prefix, TempPrefix, so the worker's
// sweeper can list and expire them (storagebackend.SweepTempParts). Keys are
// "<TempKeyspace>/att/<uuid>": PutTempPart goes through
// BlobStore.UploadShared, which writes "<tenant>/att/<id>", with this fixed
// UUID in place of a tenant. Reusing UploadShared keeps internal/storage, and
// with it the payment enclave, unchanged. No tenant has this ID: it is the
// name-based UUID of "bmail:mailqueue:temporary-parts".
const (
	TempKeyspaceID = "231ef40a-0ef1-54af-918e-e2e6ffd5e673"
	TempPrefix     = TempKeyspaceID + "/att/"
)

// TempKeyspace is TempKeyspaceID as a UUID.
var TempKeyspace = uuid.MustParse(TempKeyspaceID)

// TempPartMaxAge is the age after which no queue message can refer to a
// temporary part any more: consumers drop messages older than
// queue.StreamMaxAge, and a part is stored just before its message is
// published. The extra day covers clock differences between hosts.
const TempPartMaxAge = queue.StreamMaxAge + 24*time.Hour

// PutTempPart stores data as a temporary part and returns its key.
func PutTempPart(ctx context.Context, ps PartStore, data []byte) (string, error) {
	return ps.UploadShared(ctx, TempKeyspace, uuid.New(), data)
}

// IsPartKey reports whether s, the Data of a PlaintextAttachment, is a blob
// key rather than base64 content. Keys contain "/att/". Base64 content could
// contain it too, but only builds older than the blob keys sent content
// inline, and smtp-outbound has always used this test.
func IsPartKey(s string) bool { return strings.Contains(s, "/att/") }

// BlobRef points at a part of an InboundMessage that is stored in blob
// storage instead of inline. Size and SHA256 let the consumer check that it
// got the bytes the producer stored; they are covered by the queue message's
// HMAC.
type BlobRef struct {
	Key    string `json:"key"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"` // hex
}

// ErrPartCorrupt means a stored part does not match the size or hash in its
// reference. Retrying cannot fix it.
var ErrPartCorrupt = errors.New("queue part does not match its reference")

// PutPart stores data as a temporary part and returns a reference to it.
func PutPart(ctx context.Context, ps PartStore, data []byte) (*BlobRef, error) {
	key, err := PutTempPart(ctx, ps, data)
	if err != nil {
		return nil, fmt.Errorf("store queue part (%d bytes): %w", len(data), err)
	}
	sum := sha256.Sum256(data)
	return &BlobRef{Key: key, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}, nil
}

// GetPart downloads the part ref points at and checks its size and hash. It
// reads only temporary parts, and never more than ref.Size bytes.
func GetPart(ctx context.Context, ps PartStore, ref *BlobRef) ([]byte, error) {
	if !strings.HasPrefix(ref.Key, TempPrefix) || ref.Size < 0 {
		return nil, fmt.Errorf("%w: %q is not a temporary part", ErrPartCorrupt, ref.Key)
	}
	rc, size, err := ps.DownloadSharedStream(ctx, ref.Key)
	if err != nil {
		return nil, fmt.Errorf("download queue part %s: %w", ref.Key, err)
	}
	defer rc.Close()
	if size != ref.Size {
		return nil, fmt.Errorf("%w: %s is %d bytes, reference says %d", ErrPartCorrupt, ref.Key, size, ref.Size)
	}
	data, err := io.ReadAll(io.LimitReader(rc, ref.Size+1))
	if err != nil {
		return nil, fmt.Errorf("download queue part %s: %w", ref.Key, err)
	}
	sum := sha256.Sum256(data)
	want, err := hex.DecodeString(ref.SHA256)
	if err != nil || int64(len(data)) != ref.Size || subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return nil, fmt.Errorf("%w: %s (%d bytes)", ErrPartCorrupt, ref.Key, len(data))
	}
	return data, nil
}

// ProbePartStore stores, reads back and deletes a small part, to check at
// startup that ps can do everything a producer needs.
func ProbePartStore(ctx context.Context, ps PartStore) error {
	ref, err := PutPart(ctx, ps, []byte("mailqueue part store probe"))
	if err != nil {
		return err
	}
	defer DeleteParts(ctx, ps, []string{ref.Key})
	if _, err := GetPart(ctx, ps, ref); err != nil {
		return err
	}
	return nil
}

// TempPartsReleasable reports whether a consumer may delete the temporary
// parts of a message it just handled: the message will not be handled again
// because it succeeded (err == nil), failed permanently, or used its last
// attempt. After a failure that will be retried the parts must stay, or the
// retry would go out without them. attempt is the 0-based attempt that just
// ran.
func TempPartsReleasable(err error, permanent bool, attempt, maxAttempts int) bool {
	if err == nil || permanent {
		return true
	}
	return attempt+1 >= maxAttempts
}

// partCleanupTimeout bounds DeleteParts.
const partCleanupTimeout = 30 * time.Second

// DeleteParts deletes temporary parts, best effort: a part that cannot be
// deleted is logged and left for the sweeper. It usually runs because the
// caller's request failed or timed out, so it does not inherit the caller's
// deadline or cancellation.
func DeleteParts(ctx context.Context, ps PartStore, keys []string) {
	if ps == nil || len(keys) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), partCleanupTimeout)
	defer cancel()
	for _, k := range keys {
		if err := ps.Delete(ctx, k); err != nil {
			slog.Warn("delete temporary queue part", "key", k, "error", err)
		}
	}
}
