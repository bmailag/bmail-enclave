// Package queue provides authenticated and encrypted NATS JetStream messaging.
//
// All messages are HMAC-authenticated and XChaCha20-Poly1305 encrypted using a
// shared 32-byte key. In multi-instance deployments, this key MUST be shared
// across all publishers and subscribers on the same NATS subjects. Recommended
// distribution methods:
//   - Production (SGX): derive from a TEE-sealed master secret via HKDF
//   - Kubernetes: distribute via Sealed Secrets or HashiCorp Vault
//   - Single-process: auto-generated random key (default when nil is passed)
//
// The HMAC key is further derived via HKDF-SHA256 to produce a separate
// encryption key, ensuring cryptographic key separation.
package queue

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// streamMaxAge is how long the mail streams keep a message, and so also the
// oldest message a consumer accepts. Mail that waited in the queue while a
// consumer was down (deploy, crash, database outage) is still delivered
// within this window (BMA-46). Before, a 60 s age limit deleted it.
const streamMaxAge = 7 * 24 * time.Hour

// StreamMaxAge is streamMaxAge for other packages. No consumer handles a
// message older than it (verifyMessage), so anything a message refers to is
// unused once the message is this old (mailqueue.TempPartMaxAge).
const StreamMaxAge = streamMaxAge

// ProductionMaxPayload is the largest message production NATS accepts:
// max_payload in deploy/nats-production.conf (31MB = 32,505,856 bytes,
// BMA-68). A test pins the config file to this value. mailqueue refuses to
// publish a larger message; large inbound mail travels as blob references
// instead (BMA-81).
const ProductionMaxPayload = 31 * 1024 * 1024

// Stream definitions. MaxAge trims acked and stale messages; without it the
// streams (limits retention) kept every message until the server's storage
// cap, at which point all publishing fails (BMA-46).
//
// Every service applies this config on start (CreateOrUpdateStream), so all
// of them must run a build with the same values, or an old binary resets it.
var streamConfigs = []jetstream.StreamConfig{
	{
		Name:     "MAIL_INBOUND",
		Subjects: []string{"mail.inbound.>"},
		MaxAge:   streamMaxAge,
	},
	{
		Name:     "MAIL_OUTBOUND",
		Subjects: []string{"mail.outbound.>"},
		MaxAge:   streamMaxAge,
	},
}

// handledBucket is the JetStream key-value bucket that remembers which
// messages each consumer has handled successfully, for as long as the
// streams can still deliver them. A durable consumer that is recreated
// replays the stream from the start; without these markers every message of
// the last streamMaxAge would be handled (e.g. sent) again (BMA-47).
const handledBucket = "MAIL_HANDLED"

// Consumer redelivery settings (BMA-46).
const (
	// consumerAckWait must exceed the slowest handler (an outbound SMTP
	// send can take 90 s), or JetStream redelivers a message that is still
	// being handled and it may be sent twice.
	consumerAckWait = 5 * time.Minute
	// consumerMaxDeliver bounds retries of a message whose handler keeps
	// failing: with handlerBackoff that is about 4 days.
	consumerMaxDeliver = 100
	handlerBackoffBase = 10 * time.Second
	handlerBackoffMax  = time.Hour
)

// retryAfterError asks the consumer to redeliver the message after delay.
type retryAfterError struct {
	delay time.Duration
	err   error
}

func (e *retryAfterError) Error() string {
	return fmt.Sprintf("retry after %v: %v", e.delay, e.err)
}

func (e *retryAfterError) Unwrap() error { return e.err }

// RetryAfter returns an error that makes the queue redeliver the message
// after delay, instead of the default backoff. Handlers use it for retries
// that must survive a restart (e.g. a greylisted SMTP send).
func RetryAfter(delay time.Duration, err error) error {
	return &retryAfterError{delay: delay, err: err}
}

// permanentError marks a handler failure that will never succeed.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return "permanent: " + e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent returns an error that makes the queue drop the message at once
// (logged), instead of retrying it, e.g. for a payload that cannot be parsed.
func Permanent(err error) error { return &permanentError{err: err} }

// RetryDelay reports the delay requested by a RetryAfter error.
func RetryDelay(err error) (time.Duration, bool) {
	var ra *retryAfterError
	if errors.As(err, &ra) {
		return ra.delay, true
	}
	return 0, false
}

// Delivery describes the current delivery of a queue message.
type Delivery struct {
	// Attempt is the 1-based delivery count of this message.
	Attempt int
}

type action int

const (
	actionAck action = iota
	actionNak
	actionTerm
)

func (a action) String() string {
	switch a {
	case actionAck:
		return "ack"
	case actionNak:
		return "nak"
	default:
		return "term"
	}
}

// disposition decides what happens to a delivered message: ack on success,
// term when it fails verification or this was the last allowed delivery,
// otherwise nak with a delay (the handler's RetryAfter, or the backoff).
func disposition(verifyErr, handlerErr error, numDelivered uint64) (action, time.Duration) {
	if verifyErr != nil {
		return actionTerm, 0
	}
	if handlerErr == nil {
		return actionAck, 0
	}
	var perm *permanentError
	if numDelivered >= consumerMaxDeliver || errors.As(handlerErr, &perm) {
		return actionTerm, 0
	}
	var ra *retryAfterError
	if errors.As(handlerErr, &ra) {
		return actionNak, ra.delay
	}
	return actionNak, handlerBackoff(numDelivered)
}

// handlerBackoff is 10 s, 20 s, 40 s, … capped at one hour.
func handlerBackoff(numDelivered uint64) time.Duration {
	d := handlerBackoffBase
	for i := uint64(1); i < numDelivered && d < handlerBackoffMax; i++ {
		d *= 2
	}
	if d > handlerBackoffMax {
		d = handlerBackoffMax
	}
	return d
}

// QueueClient wraps a NATS JetStream connection for mail queue operations.
// Messages are encrypted with XChaCha20-Poly1305 and authenticated with
// HMAC-SHA256 to prevent both eavesdropping and injection (audit fix F-6).
type QueueClient struct {
	conn    *nats.Conn
	js      jetstream.JetStream
	hmacKey []byte // 32-byte HMAC key for message authentication
	encKey  []byte // 32-byte XChaCha20-Poly1305 key derived from hmacKey
}

// NewQueueClient connects to NATS and ensures the required streams exist.
// hmacKey must be exactly 32 bytes. If nil, a random key is generated
// (suitable for single-process deployments; multi-process must share a key).
// IsConnected returns true if the NATS connection is active.
func (q *QueueClient) IsConnected() bool {
	return q.conn.IsConnected()
}

func NewQueueClient(url string, hmacKey ...[]byte) (*QueueClient, error) {
	var nc *nats.Conn
	var err error
	const maxRetries = 5
	for attempt := 0; attempt <= maxRetries; attempt++ {
		nc, err = nats.Connect(url,
			nats.RetryOnFailedConnect(true),
			nats.MaxReconnects(-1),
			nats.ReconnectWait(2*time.Second),
		)
		if err == nil {
			break
		}
		if attempt < maxRetries {
			backoff := time.Duration(1<<uint(attempt)) * time.Second
			slog.Warn("NATS connect failed, retrying", "attempt", attempt+1, "backoff", backoff, "error", err)
			time.Sleep(backoff)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("connect to nats after %d attempts: %w", maxRetries+1, err)
	}

	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("create jetstream context: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, cfg := range streamConfigs {
		_, err := js.CreateOrUpdateStream(ctx, cfg)
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("ensure stream %s: %w", cfg.Name, err)
		}
	}

	var key []byte
	if len(hmacKey) > 0 && len(hmacKey[0]) == 32 {
		key = hmacKey[0]
	} else {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			nc.Close()
			return nil, fmt.Errorf("generate HMAC key: %w", err)
		}
	}

	// Derive a separate encryption key from the HMAC key using HKDF
	// to maintain key separation between authentication and encryption.
	encKey, err := deriveQueueEncKey(key)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}

	return &QueueClient{conn: nc, js: js, hmacKey: key, encKey: encKey}, nil
}

// deriveQueueEncKey derives a 32-byte encryption key from the HMAC key
// using HKDF-SHA256 with domain separation.
// F-7 fix: Uses a fixed application-specific salt instead of nil. Per RFC 5869 §2.2,
// nil salt defaults to a zero-filled string which is fine for high-entropy IKM,
// but an explicit salt provides additional defense-in-depth.
var queueHKDFSalt = []byte("bmail-queue-hkdf-salt-v1")

func deriveQueueEncKey(hmacKey []byte) ([]byte, error) {
	reader := hkdf.New(sha256.New, hmacKey, queueHKDFSalt, []byte("bmail-queue-encryption-v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("HKDF derive: %w", err)
	}
	return key, nil
}

// Publish sends data to the given subject via JetStream.
// The message is prefixed with a 32-byte HMAC-SHA256 tag.
func (q *QueueClient) Publish(ctx context.Context, subject string, data []byte) error {
	signed, err := q.signMessage(data, subject)
	if err != nil {
		return fmt.Errorf("sign message: %w", err)
	}
	_, err = q.js.Publish(ctx, subject, signed)
	if err != nil {
		return fmt.Errorf("publish to %s: %w", subject, err)
	}
	return nil
}

const hmacTagSize = 32

const timestampSize = 8

// maxMessageAge is the oldest message verifyMessage accepts. It equals the
// stream retention: a message the stream still holds is legitimate mail
// that waited for a consumer, and must be delivered (BMA-46). The earlier
// 60 s limit deleted mail after any consumer outage longer than a minute.
//
// A message handled once is not handled again within the window: consumers
// record handled messages in handledBucket and resume after their ack floor
// when recreated (BMA-47).
const maxMessageAge = streamMaxAge

// signMessage encrypts data with XChaCha20-Poly1305, then prepends
// HMAC-SHA256(key, timestamp || ciphertext) for freshness verification.
// Wire format: [32-byte HMAC tag] [8-byte unix timestamp] [24-byte nonce] [ciphertext+tag]
//
// Encryption prevents metadata leakage on the NATS bus (audit fix F-6).
// HMAC over the ciphertext provides timestamp-based replay protection.
// The NATS subject is bound as AEAD additional authenticated data (AAD)
// to prevent cross-subject message redirection (audit fix F-A2).
func (q *QueueClient) signMessage(data []byte, subject string) ([]byte, error) {
	// Encrypt the payload with subject as AAD to prevent cross-subject redirection.
	aead, err := chacha20poly1305.NewX(q.encKey)
	if err != nil {
		return nil, fmt.Errorf("create XChaCha20-Poly1305: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, data, []byte(subject))

	// Build the encrypted payload: nonce || ciphertext
	encPayload := make([]byte, len(nonce)+len(ciphertext))
	copy(encPayload, nonce)
	copy(encPayload[len(nonce):], ciphertext)

	// HMAC over timestamp and encrypted payload for freshness.
	now := time.Now().Unix()
	tsBuf := make([]byte, timestampSize)
	binary.BigEndian.PutUint64(tsBuf, uint64(now))

	mac := hmac.New(sha256.New, q.hmacKey)
	lenBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(lenBuf, uint64(len(encPayload)))
	mac.Write(tsBuf)
	mac.Write(lenBuf)
	mac.Write(encPayload)
	tag := mac.Sum(nil)

	out := make([]byte, hmacTagSize+timestampSize+len(encPayload))
	copy(out, tag)
	copy(out[hmacTagSize:], tsBuf)
	copy(out[hmacTagSize+timestampSize:], encPayload)
	return out, nil
}

// verifyMessage checks HMAC tag and timestamp freshness, then decrypts
// the payload. The subject must match what was passed to signMessage;
// mismatched subjects cause AEAD authentication failure (F-A2 fix).
func (q *QueueClient) verifyMessage(signed []byte, subject string) ([]byte, error) {
	if len(signed) < hmacTagSize+timestampSize+chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("message too short for verification")
	}
	tag := signed[:hmacTagSize]
	tsBuf := signed[hmacTagSize : hmacTagSize+timestampSize]
	encPayload := signed[hmacTagSize+timestampSize:]

	// Verify HMAC.
	mac := hmac.New(sha256.New, q.hmacKey)
	lenBuf := make([]byte, 8)
	binary.BigEndian.PutUint64(lenBuf, uint64(len(encPayload)))
	mac.Write(tsBuf)
	mac.Write(lenBuf)
	mac.Write(encPayload)
	expected := mac.Sum(nil)

	if !hmac.Equal(tag, expected) {
		return nil, fmt.Errorf("HMAC verification failed: message rejected")
	}

	// Verify timestamp freshness to prevent replay attacks.
	msgTime := int64(binary.BigEndian.Uint64(tsBuf))
	now := time.Now().Unix()
	age := now - msgTime
	const maxClockSkew = 30 // seconds into the future allowed
	if age < -maxClockSkew {
		return nil, fmt.Errorf("message from future (%ds ahead), possible clock skew or replay", -age)
	}
	if age > int64(maxMessageAge.Seconds()) {
		return nil, fmt.Errorf("message too old (%ds), possible replay attack", age)
	}

	// Decrypt the payload.
	if len(encPayload) < chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("encrypted payload too short")
	}
	nonce := encPayload[:chacha20poly1305.NonceSizeX]
	ciphertext := encPayload[chacha20poly1305.NonceSizeX:]

	aead, err := chacha20poly1305.NewX(q.encKey)
	if err != nil {
		return nil, fmt.Errorf("create XChaCha20-Poly1305: %w", err)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(subject))
	if err != nil {
		return nil, fmt.Errorf("decrypt queue message: %w", err)
	}

	return plaintext, nil
}

// Subscribe creates a durable consumer on the given subject and calls handler for each message.
// A handler error makes the message redeliver with a backoff; see disposition.
func (q *QueueClient) Subscribe(subject string, handler func(msg []byte) error) error {
	return q.SubscribeWithDelivery(subject, func(msg []byte, _ Delivery) error { return handler(msg) })
}

// SubscribeWithDelivery is Subscribe for handlers that need to know which
// delivery of the message this is (e.g. to count their own retries).
func (q *QueueClient) SubscribeWithDelivery(subject string, handler func(msg []byte, d Delivery) error) error {
	// Determine which stream this subject belongs to.
	streamName := ""
	for _, cfg := range streamConfigs {
		for _, s := range cfg.Subjects {
			// Simple prefix match: "mail.inbound.>" matches "mail.inbound.*"
			prefix := s[:len(s)-1] // strip ">"
			if len(subject) >= len(prefix) && subject[:len(prefix)] == prefix {
				streamName = cfg.Name
				break
			}
		}
		if streamName != "" {
			break
		}
	}
	if streamName == "" {
		return fmt.Errorf("no stream found for subject: %s", subject)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sanitized := strings.NewReplacer(".", "_", ">", "all", "*", "any").Replace(subject)
	consumerName := streamName + "_" + sanitized

	// Self-heal stale durable state. JetStream durables persist their
	// "last delivered" stream sequence across process restarts, but the
	// stream itself can be rebuilt independently (manual recovery, disk
	// repair, file-store corruption, our own dev-time wipe). When that
	// happens the consumer's delivered.stream_seq sits above the
	// stream's current last_seq, so the broker silently drops every
	// new message — the consumer is "ahead" of the stream and won't
	// rewind on its own. CreateOrUpdateConsumer would happily reuse
	// that bad state. Detect it here and delete first so the
	// CreateOrUpdate below makes a fresh consumer at seq 0.
	if existing, gerr := q.js.Consumer(ctx, streamName, consumerName); gerr == nil {
		consumerInfo, cerr := existing.Info(ctx)
		streamRef, srefErr := q.js.Stream(ctx, streamName)
		if cerr == nil && srefErr == nil {
			streamInfo, sinfoErr := streamRef.Info(ctx)
			if sinfoErr == nil && consumerInfo != nil && streamInfo != nil &&
				consumerInfo.Delivered.Stream > streamInfo.State.LastSeq {
				slog.Warn("stale jetstream consumer detected — deleting to self-heal",
					"stream", streamName,
					"consumer", consumerName,
					"consumer_delivered_seq", consumerInfo.Delivered.Stream,
					"stream_last_seq", streamInfo.State.LastSeq,
				)
				if derr := q.js.DeleteConsumer(ctx, streamName, consumerName); derr != nil {
					// Continue — CreateOrUpdate may still succeed; if not
					// the surrounding error is the one to surface.
					slog.Warn("delete stale consumer failed",
						"consumer", consumerName, "error", derr)
				}
			}
		}
	}

	handled := q.handledStore()

	consumerCfg := jetstream.ConsumerConfig{
		Durable:       consumerName,
		FilterSubject: subject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       consumerAckWait,
		MaxDeliver:    consumerMaxDeliver,
	}
	// Remember how far an existing consumer has handled the stream. If the
	// consumer is later deleted, recreate it after that point instead of
	// replaying everything the stream still holds: messages handled before
	// the handled-message markers existed would otherwise run again (BMA-47).
	if existing, gerr := q.js.Consumer(ctx, streamName, consumerName); gerr == nil {
		if info, ierr := existing.Info(ctx); ierr == nil {
			handled.saveFloor(consumerName, info.AckFloor.Stream)
		}
	} else if errors.Is(gerr, jetstream.ErrConsumerNotFound) {
		if floor, ok := handled.floor(consumerName); ok {
			var lastSeq uint64
			if st, serr := q.js.Stream(ctx, streamName); serr == nil {
				if si, ierr := st.Info(ctx); ierr == nil {
					lastSeq = si.State.LastSeq
				}
			}
			// A floor beyond the stream's end means the stream was rebuilt
			// (see the self-heal above): its messages are all new.
			if floor > 0 && floor <= lastSeq {
				consumerCfg.DeliverPolicy = jetstream.DeliverByStartSequencePolicy
				consumerCfg.OptStartSeq = floor + 1
				slog.Warn("recreating consumer after its last acked message",
					"stream", streamName, "consumer", consumerName, "start_seq", floor+1)
			}
		}
	}

	cons, err := q.js.CreateOrUpdateConsumer(ctx, streamName, consumerCfg)
	if err != nil {
		return fmt.Errorf("create consumer for %s: %w", subject, err)
	}

	_, err = cons.Consume(func(msg jetstream.Msg) {
		var numDelivered, streamSeq uint64 = 1, 0
		if md, mdErr := msg.Metadata(); mdErr == nil {
			numDelivered, streamSeq = md.NumDelivered, md.Sequence.Stream
		}

		data, verifyErr := q.verifyMessage(msg.Data(), msg.Subject())
		var handlerErr error
		if verifyErr == nil {
			key := consumerName + "." + messageID(msg.Data())
			if handled.seen(key) {
				slog.Info("queue message already handled, skipping",
					"subject", msg.Subject(), "stream_seq", streamSeq, "attempt", numDelivered)
				_ = msg.Ack()
				return
			}
			handlerErr = handler(data, Delivery{Attempt: int(numDelivered)})
			if handlerErr == nil {
				handled.mark(key)
			}
		}

		act, delay := disposition(verifyErr, handlerErr, numDelivered)
		switch act {
		case actionAck:
			_ = msg.Ack()
		case actionNak:
			slog.Warn("queue handler failed, will retry",
				"subject", msg.Subject(), "stream_seq", streamSeq,
				"attempt", numDelivered, "retry_in", delay, "error", handlerErr)
			_ = msg.NakWithDelay(delay)
		case actionTerm:
			// Dropping a message loses mail: always leave a trace (BMA-46).
			reason := verifyErr
			if reason == nil {
				reason = handlerErr
			}
			slog.Error("queue message dropped",
				"subject", msg.Subject(), "stream_seq", streamSeq,
				"attempt", numDelivered, "verify_failed", verifyErr != nil, "error", reason)
			_ = msg.Term()
		}
	})
	if err != nil {
		return fmt.Errorf("consume %s: %w", subject, err)
	}

	return nil
}

// messageID identifies a verified message by its random AEAD nonce, which
// the HMAC covers, so it cannot be changed without the queue key. Only call
// it after verifyMessage succeeded.
func messageID(signed []byte) string {
	start := hmacTagSize + timestampSize
	return hex.EncodeToString(signed[start : start+chacha20poly1305.NonceSizeX])
}

// handledStore records successfully handled messages (BMA-47). Every
// failure is logged and treated as "not seen": a rare duplicate is better
// than a lost mail.
type handledStore struct{ kv jetstream.KeyValue }

func (q *QueueClient) handledStore() *handledStore {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	kv, err := q.js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  handledBucket,
		TTL:     streamMaxAge,
		History: 1,
		Storage: jetstream.FileStorage,
	})
	if err != nil {
		slog.Warn("handled-message store unavailable; repeats will not be detected", "bucket", handledBucket, "error", err)
		return &handledStore{}
	}
	return &handledStore{kv: kv}
}

func (h *handledStore) seen(key string) bool {
	if h.kv == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := h.kv.Get(ctx, key)
	if err == nil {
		return true
	}
	if !errors.Is(err, jetstream.ErrKeyNotFound) {
		slog.Warn("handled-message lookup failed, handling anyway", "key", key, "error", err)
	}
	return false
}

// floorKey holds a consumer's last known ack floor (stream sequence).
func floorKey(consumer string) string { return consumer + ".floor" }

func (h *handledStore) saveFloor(consumer string, seq uint64) {
	if h.kv == nil || seq == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := h.kv.Put(ctx, floorKey(consumer), []byte(strconv.FormatUint(seq, 10))); err != nil {
		slog.Warn("recording consumer ack floor failed", "consumer", consumer, "error", err)
	}
}

func (h *handledStore) floor(consumer string) (uint64, bool) {
	if h.kv == nil {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	e, err := h.kv.Get(ctx, floorKey(consumer))
	if err != nil {
		return 0, false
	}
	seq, err := strconv.ParseUint(string(e.Value()), 10, 64)
	return seq, err == nil
}

func (h *handledStore) mark(key string) {
	if h.kv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := h.kv.Put(ctx, key, []byte{1}); err != nil {
		slog.Warn("recording handled message failed; a replay could repeat it", "key", key, "error", err)
	}
}

// Drain initiates a graceful drain of the NATS connection, allowing inflight
// messages to be processed before closing. Blocks until drain completes or
// the context is cancelled.
func (q *QueueClient) Drain(ctx context.Context) error {
	if err := q.conn.Drain(); err != nil {
		return fmt.Errorf("drain: %w", err)
	}
	// Wait for drain to complete or context to expire.
	select {
	case <-ctx.Done():
		q.conn.Close()
		return ctx.Err()
	case <-func() chan struct{} {
		ch := make(chan struct{})
		go func() {
			q.conn.FlushTimeout(30 * time.Second)
			for q.conn.IsDraining() {
				time.Sleep(50 * time.Millisecond)
			}
			close(ch)
		}()
		return ch
	}():
		return nil
	}
}

// Close closes the NATS connection.
func (q *QueueClient) Close() {
	q.conn.Close()
}
