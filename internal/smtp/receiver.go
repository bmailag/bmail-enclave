package smtp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"os"
	"strings"
	"time"

	gosmtp "github.com/emersion/go-smtp"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/bmailag/bmail/internal/crypto"
	"github.com/bmailag/bmail/internal/gateway"
	"github.com/bmailag/bmail/internal/reserved"
	"github.com/bmailag/bmail/internal/storage"
)

// SMTP server configuration constants.
//
// maxMessageBytes is the SMTP SIZE limit, 37 MiB, so a 25 MB attachment
// fits after base64. The queue message does not grow with it: the encrypted
// parts of a large message go to blob storage and the queue carries
// references (BMA-81). TestInboundPayloadFitsQueue checks a message of this
// size in every known shape.
const (
	smtpReadWriteTimeout = 60 * time.Second
	maxMessageBytes      = 37 * 1024 * 1024 // see above (BMA-81)
	maxRecipients        = 50
	rcptLookupTimeout    = 5 * time.Second
	rcptTimingPad        = 50 * time.Millisecond
)

// Time budgets for processing one DATA (vars so tests can shorten them).
// Each delivery target gets dataProcessTimeout, plus dataBudgetPerMiB for
// each MiB of the email, which covers storing a large email's parts in blob
// storage (BMA-81); the whole DATA gets at most dataTotalTimeout, well under
// the 10 minutes RFC 5321 gives a client to wait for the reply (BMA-93).
var (
	dataProcessTimeout = 30 * time.Second
	dataBudgetPerMiB   = 2 * time.Second
	dataTotalTimeout   = 5 * time.Minute
)

// targetBudget is the time one delivery target gets for an email of size
// bytes.
func targetBudget(size int) time.Duration {
	return dataProcessTimeout + time.Duration(size>>20)*dataBudgetPerMiB
}

// SMTPReceiver is the SMTP server that receives inbound mail.
type SMTPReceiver struct {
	authStore          *storage.AuthStore
	billingStore       *storage.BillingStore       // optional — enables over-cap soft-bounce at RCPT TO
	driveStore         *storage.DriveStore         // optional — feeds drive usage into the over-cap check
	adminStore         *storage.AdminStore         // optional — enables role-message capture for postmaster/abuse/...
	defaultDomainStore *storage.DefaultDomainStore // optional — required alongside adminStore to scope reservation to bmail-managed domains
	groupStore         *storage.GroupStore         // optional — enables E2E private group delivery (ADR-012)
	pipeline           *Pipeline
	server             *gosmtp.Server
	tlsConfig          *tls.Config
	connLimiter        *ConnRateLimiter
}

// ReceiverOption configures optional dependencies for SMTPReceiver.
type ReceiverOption func(*SMTPReceiver)

// WithReceiverRedis sets the Redis client for connection rate limiting.
func WithReceiverRedis(rdb *redis.Client) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.connLimiter = NewConnRateLimiter(WithConnRateRedis(rdb))
	}
}

// WithConnLimiter sets a custom connection rate limiter (useful for testing).
func WithConnLimiter(limiter *ConnRateLimiter) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.connLimiter = limiter
	}
}

// WithBillingStore enables the over-cap soft-bounce at RCPT TO. When set,
// the receiver checks effective storage limit vs used for the recipient
// and returns "452 4.2.2 mailbox over quota" if over. Without this,
// quota enforcement falls back to whatever the worker / mail service
// applies post-delivery (which today is nothing for the inbound path).
func WithBillingStore(billing *storage.BillingStore) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.billingStore = billing
	}
}

// WithDriveStore feeds drive usage into the over-cap check (mail + drive
// share the same per-user storage cap). Optional — without it, the
// quota check sees only mail usage.
func WithDriveStore(drive *storage.DriveStore) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.driveStore = drive
	}
}

// WithAdminStore enables role-message capture for reserved local-parts
// (postmaster, abuse, security, …). When set, RCPT TO for an unknown
// reserved address on a default domain is accepted and the message is
// written to role_messages instead of routed through the encrypted
// mail pipeline. Pair with WithDefaultDomainStore so the reservation
// only applies to bmail-managed domains; on custom domains, owners
// can still register their own postmaster/abuse handles.
func WithAdminStore(admin *storage.AdminStore) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.adminStore = admin
	}
}

// WithDefaultDomainStore scopes reserved-address capture to
// bmail-managed default domains. Required for role-message capture to
// kick in.
func WithDefaultDomainStore(d *storage.DefaultDomainStore) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.defaultDomainStore = d
	}
}

// WithGroupStore enables E2E private group delivery (ADR-012). When set, RCPT
// TO for a registered group address is accepted and the message is encrypted
// once to the group key and fanned to members. Without it, group addresses
// resolve to nothing (rejected like any unknown recipient) — existing user /
// alias / catch-all delivery is unaffected either way.
func WithGroupStore(gs *storage.GroupStore) ReceiverOption {
	return func(r *SMTPReceiver) {
		r.groupStore = gs
	}
}

// NewSMTPReceiver creates a new SMTP receiver.
func NewSMTPReceiver(authStore *storage.AuthStore, pipeline *Pipeline, tlsConfig *tls.Config, opts ...ReceiverOption) *SMTPReceiver {
	r := &SMTPReceiver{
		authStore:   authStore,
		pipeline:    pipeline,
		tlsConfig:   tlsConfig,
		connLimiter: NewConnRateLimiter(), // default: in-memory only
	}

	for _, opt := range opts {
		opt(r)
	}

	s := gosmtp.NewServer(r)
	s.Domain = os.Getenv("SMTP_HOSTNAME")
	if s.Domain == "" {
		s.Domain = "bmail.ag"
	}
	s.ReadTimeout = smtpReadWriteTimeout
	s.WriteTimeout = smtpReadWriteTimeout
	s.MaxMessageBytes = maxMessageBytes
	s.MaxRecipients = maxRecipients
	s.AllowInsecureAuth = false

	if tlsConfig != nil {
		s.TLSConfig = tlsConfig
	}

	r.server = s
	return r
}

// ListenAndServe starts the SMTP server on the given address.
func (r *SMTPReceiver) ListenAndServe(addr string) error {
	r.server.Addr = addr
	slog.Info("SMTP server listening", "addr", addr)
	return r.server.ListenAndServe()
}

// Shutdown gracefully drains inflight SMTP sessions before closing.
func (r *SMTPReceiver) Shutdown(ctx context.Context) error {
	return r.server.Shutdown(ctx)
}

// Close immediately shuts down the SMTP server without draining.
func (r *SMTPReceiver) Close() error {
	return r.server.Close()
}

// NewSession implements the go-smtp Backend interface.
func (r *SMTPReceiver) NewSession(c *gosmtp.Conn) (gosmtp.Session, error) {
	// Per-IP connection rate limiting.
	if r.connLimiter != nil && c != nil {
		if addr := c.Conn().RemoteAddr(); addr != nil {
			if !r.connLimiter.Allow(addr) {
				return nil, &gosmtp.SMTPError{
					Code:    421,
					Message: "too many connections from your IP, try again later",
				}
			}
		}
	}

	return &session{
		receiver: r,
		conn:     c,
	}, nil
}

// session implements the go-smtp Session interface.
type session struct {
	receiver       *SMTPReceiver
	conn           *gosmtp.Conn
	from           string
	recipients     []string // user-mail recipients, routed through the encrypted pipeline
	roleRecipients []string // reserved-address recipients on default domains, routed to role_messages
	groupRecipients []string // E2E private group addresses (ADR-012), encrypted once to the group key
	clientIP       net.IP
	helo           string
}

// AuthMechanisms implements gosmtp.Session — we don't require auth for inbound.
func (s *session) AuthMechanisms() []string {
	return nil
}

// Auth implements gosmtp.Session — reject auth attempts on inbound.
func (s *session) Auth(mech string) (gosmtp.Session, error) {
	return nil, errors.New("authentication not supported on inbound")
}

// Mail implements gosmtp.Session — handles MAIL FROM.
func (s *session) Mail(from string, opts *gosmtp.MailOptions) error {
	// Basic validation of the from address.
	from = strings.TrimSpace(from)
	if from == "" {
		// Empty MAIL FROM is allowed (bounce messages per RFC 5321).
		s.from = ""
		return nil
	}

	// Extract just the email address if it's in angle brackets.
	from = stripAngleBrackets(from)

	// RFC 5321 validation: reject control characters and require '@'.
	if from != "" {
		if containsControlChars(from) {
			return &gosmtp.SMTPError{Code: 553, EnhancedCode: gosmtp.EnhancedCode{5, 1, 7}, Message: "invalid sender address"}
		}
		if !strings.Contains(from, "@") {
			return &gosmtp.SMTPError{Code: 553, EnhancedCode: gosmtp.EnhancedCode{5, 1, 7}, Message: "invalid sender address format"}
		}
	}

	s.from = from

	// Capture client IP and HELO hostname from the connection.
	if s.conn != nil {
		if addr := s.conn.Conn().RemoteAddr(); addr != nil {
			if tcpAddr, ok := addr.(*net.TCPAddr); ok {
				s.clientIP = tcpAddr.IP
			}
		}
		s.helo = s.conn.Hostname()
	}

	return nil
}

// Rcpt implements gosmtp.Session — handles RCPT TO.
func (s *session) Rcpt(to string, opts *gosmtp.RcptOptions) error {
	to = stripAngleBrackets(strings.TrimSpace(to))
	if to == "" || containsControlChars(to) {
		return &gosmtp.SMTPError{
			Code:         553,
			EnhancedCode: gosmtp.EnhancedCode{5, 1, 3},
			Message:      "bad recipient address syntax",
		}
	}

	// Reserved local-part on a bmail-managed default domain → role
	// inbox. Skip the user-lookup + storage-cap gates because these
	// are platform addresses with no user row. Reservation only
	// applies on default domains so custom-domain owners can still
	// register their own postmaster/abuse mailboxes against their own
	// users table row.
	rcptStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), rcptLookupTimeout)
	defer cancel()

	if s.receiver.adminStore != nil && s.receiver.defaultDomainStore != nil {
		if at := strings.IndexByte(to, '@'); at > 0 {
			local, dom := to[:at], to[at+1:]
			if reserved.IsLocalPart(local) {
				isDefault, derr := s.receiver.defaultDomainStore.IsDefaultDomain(ctx, dom)
				if derr == nil && isDefault {
					// Pad timing too — still leaks "default domain or
					// not" via response time, but doesn't leak
					// per-user enumeration.
					padSMTPTiming(rcptStart)
					s.roleRecipients = append(s.roleRecipients, strings.ToLower(to))
					return nil
				}
			}
		}
	}

	// Resolve the recipient: exact mailbox, then alias, then domain catch-all
	// (ADR-010). Timing is padded to prevent user enumeration via RCPT TO probing.
	user, err := s.receiver.authStore.ResolveRecipient(ctx, to)

	if err != nil {
		// Not a user / alias / catch-all. Before bouncing, check whether it's a
		// registered E2E private group (ADR-012). This is a pure fallback — the
		// user path above is untouched; only an otherwise-unknown address reaches
		// here. A group lookup that errors falls through to the normal 550.
		if s.receiver.groupStore != nil {
			if g, gErr := s.receiver.groupStore.GetGroupByAddress(ctx, strings.ToLower(to)); gErr == nil && g != nil {
				// Posting policy (migration 117): a members-only group rejects mail
				// from anyone who isn't a member. 'anyone' groups stay open. The
				// sender is a member iff MAIL FROM resolves to a user row that's in
				// the group — external senders never match, which is the point.
				if g.PostingPolicy == "members" && !s.senderIsGroupMember(ctx, g.GroupID) {
					padSMTPTiming(rcptStart)
					return &gosmtp.SMTPError{
						Code:         550,
						EnhancedCode: gosmtp.EnhancedCode{5, 7, 1},
						Message:      "only members may post to this group",
					}
				}
				// A group whose public key cannot be used can never be delivered
				// to; refuse it now, like a mailbox without a usable key (BMA-94).
				if _, kerr := ecdh.X25519().NewPublicKey(g.PublicKeyX25519); kerr != nil {
					padSMTPTiming(rcptStart)
					slog.Warn("rcpt 550 group has no usable key", "to", gateway.RedactEmail(to))
					return &gosmtp.SMTPError{
						Code:         550,
						EnhancedCode: gosmtp.EnhancedCode{5, 2, 1},
						Message:      "the email account that you tried to reach is disabled and not accepting messages",
					}
				}
				padSMTPTiming(rcptStart)
				s.groupRecipients = append(s.groupRecipients, strings.ToLower(to))
				return nil
			}
		}
		padSMTPTiming(rcptStart)
		// 550 5.1.1 mirrors Gmail / Outlook for unknown recipient. Hard
		// bounce — sender's MTA emits the DSN immediately. The padded
		// timing above (rcptLookupTimeout / padSMTPTiming) prevents
		// enumeration via response-time correlation.
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 1, 1},
			Message:      "the email account that you tried to reach does not exist",
		}
	}

	padSMTPTiming(rcptStart)

	// Whitelist of statuses that are still receiving mail. lapsed_to_free
	// (lapsed paid → free), prune_warned, and pruning are still
	// receiving — the user is functional, just on the free tier or in
	// the cleanup window. Tombstone, deleted_tombstone, suspended,
	// pending_payment, and the legacy purge_pending / deletion_pending
	// states are not.
	status := user.AccountStatus
	if status == "" {
		status = "active"
	}
	receivingStatuses := map[string]bool{
		"active":          true,
		"payment_failed":  true,
		"lapsed_to_free":  true,
		"prune_warned":    true,
		"pruning":         true,
	}
	if !receivingStatuses[status] {
		// Differentiate the bounce reason so the sender's DSN is
		// clear about why delivery failed:
		//   - tombstone / deleted_tombstone → 5.1.6 mailbox has been
		//     archived or deleted
		//   - suspended / pending_payment / purge_pending /
		//     deletion_pending → 5.2.1 mailbox is disabled
		switch status {
		case "tombstone", "deleted_tombstone", "purge_pending", "deletion_pending":
			return &gosmtp.SMTPError{
				Code:         550,
				EnhancedCode: gosmtp.EnhancedCode{5, 1, 6},
				Message:      "the email account that you tried to reach has been deleted",
			}
		default:
			return &gosmtp.SMTPError{
				Code:         550,
				EnhancedCode: gosmtp.EnhancedCode{5, 2, 1},
				Message:      "the email account that you tried to reach is disabled and not accepting messages",
			}
		}
	}

	// A mailbox whose public key cannot be used can never be delivered to:
	// accepting it here only fails in Data on every retry, and, since one
	// failed recipient makes the whole delivery 451, delays the others too.
	// Refuse it now, permanently, like the statuses above (BMA-94).
	if _, kerr := ecdh.X25519().NewPublicKey(user.PublicKeyEncryption); kerr != nil && !s.hasUsableTarget(ctx, to) {
		slog.Warn("rcpt 550 recipient has no usable key", "to", gateway.RedactEmail(to))
		return &gosmtp.SMTPError{
			Code:         550,
			EnhancedCode: gosmtp.EnhancedCode{5, 2, 1},
			Message:      "the email account that you tried to reach is disabled and not accepting messages",
		}
	}

	// Storage over-cap → soft-bounce. Sender's MTA queues and retries
	// for ~5 days, giving the user time to upgrade or clear space
	// before mail is permanently lost. Skipped silently if the billing
	// store isn't wired in (dev / test).
	if s.receiver.billingStore != nil {
		limit, lerr := s.receiver.billingStore.EffectiveStorageLimit(ctx, user.UserID, user.AccountType, user.Tier)
		if lerr == nil && limit > 0 {
			var driveUsed int64
			if s.receiver.driveStore != nil {
				if du, _, derr := s.receiver.driveStore.GetStorageUsed(ctx, user.UserID, user.TenantID); derr == nil {
					driveUsed = du
				}
			}
			used, uerr := s.receiver.billingStore.EffectiveStorageUsed(ctx, user.UserID, user.TenantID, user.AccountType, driveUsed)
			if uerr == nil && used >= limit {
				// Hard 552 5.2.2 — matches Gmail / Outlook / Yahoo /
				// Proton. Soft 452 was the older "transient" reading
				// of RFC 3463, but every major provider now uses the
				// permanent 5xx form so the sender's MTA bounces
				// immediately instead of queuing for ~5 days. Better
				// UX: sender gets actionable feedback, recipient can
				// clear space and ask for a resend.
				slog.Info("rcpt 552 over quota",
					"to", gateway.RedactEmail(to),
					"used_bytes", used,
					"limit_bytes", limit)
				return &gosmtp.SMTPError{
					Code:         552,
					EnhancedCode: gosmtp.EnhancedCode{5, 2, 2},
					Message:      "mailbox over quota — recipient is over their storage limit, ask them to clear space or upgrade",
				}
			}
		}
	}

	s.recipients = append(s.recipients, to)
	return nil
}

// padSMTPTiming ensures RCPT TO lookups take a consistent minimum time
// to prevent timing-based email address enumeration.
func padSMTPTiming(start time.Time) {
	const minDuration = rcptTimingPad
	elapsed := time.Since(start)
	if elapsed < minDuration {
		time.Sleep(minDuration - elapsed)
	}
}

// senderIsGroupMember reports whether the envelope sender (MAIL FROM) resolves
// to a bmail user that belongs to the group. Used to enforce a members-only
// posting policy. Any lookup miss (external sender, unknown address) is a
// non-member — fail closed.
func (s *session) senderIsGroupMember(ctx context.Context, groupID uuid.UUID) bool {
	if s.from == "" || s.receiver.authStore == nil || s.receiver.groupStore == nil {
		return false
	}
	u, err := s.receiver.authStore.GetUserByAddress(ctx, s.from)
	if err != nil || u == nil {
		return false
	}
	m, err := s.receiver.groupStore.GetMember(ctx, groupID, u.UserID)
	return err == nil && m != nil
}

// hasUsableTarget reports whether an address that resolves to several
// mailboxes (a distribution alias) has at least one with a usable public key.
// ResolveRecipient returns only one target; Data delivers to all of them and
// skips any without a usable key (BMA-94).
func (s *session) hasUsableTarget(ctx context.Context, to string) bool {
	targets, err := s.receiver.authStore.ResolveRecipientAddresses(ctx, to)
	if err != nil || len(targets) < 2 {
		return false
	}
	for _, addr := range targets {
		u, uerr := s.receiver.authStore.GetUserByAddress(ctx, addr)
		if uerr != nil {
			continue
		}
		if _, kerr := ecdh.X25519().NewPublicKey(u.PublicKeyEncryption); kerr == nil {
			return true
		}
	}
	return false
}

// Data implements gosmtp.Session — handles the DATA command.
func (s *session) Data(r io.Reader) error {
	// Limit message size to prevent memory exhaustion from slow-read attacks.
	lr := io.LimitReader(r, maxMessageBytes+1)
	rawMessage, err := io.ReadAll(lr)
	if err != nil {
		// go-smtp sends an *SMTPError's own code only when it gets one
		// unwrapped; anything else becomes "554 5.0.0 transaction failed".
		// Its reader refuses data past MaxMessageBytes with ErrDataTooLarge
		// (552 5.3.4), which must reach the sender as such (BMA-81).
		var smtpErr *gosmtp.SMTPError
		if errors.As(err, &smtpErr) {
			return smtpErr
		}
		return fmt.Errorf("read message data: %w", err)
	}
	if int64(len(rawMessage)) > maxMessageBytes {
		return gosmtp.ErrDataTooLarge
	}

	if len(s.recipients) == 0 && len(s.roleRecipients) == 0 && len(s.groupRecipients) == 0 {
		return &gosmtp.SMTPError{
			Code:    503,
			Message: "no recipients specified",
		}
	}

	clientIP := s.clientIP
	if clientIP == nil {
		clientIP = net.IPv4(127, 0, 0, 1)
	}

	// ProcessMessage and ProcessGroupMessage zero the raw message they are
	// given when they finish, so each recipient gets its own copy. Passing
	// the one buffer to every recipient gave every recipient after the first
	// all-zero bytes, and the mail was lost for them (BMA-93). The original
	// is zeroed when Data returns.
	defer crypto.ZeroBytes(rawMessage)

	// Process message for each recipient independently.
	// Partial success: deliver what we can, failures bounce asynchronously.
	// The whole DATA gets at most dataTotalTimeout; each delivery target
	// below gets its own dataProcessTimeout within it, so a delivery to many
	// recipients does not run out of time part-way (BMA-93).
	ctx, cancel := context.WithTimeout(context.Background(), dataTotalTimeout)
	defer cancel()
	budget := targetBudget(len(rawMessage))
	withTargetBudget := func(deliver func(context.Context) error) error {
		tctx, tcancel := context.WithTimeout(ctx, budget)
		defer tcancel()
		return deliver(tctx)
	}

	// Role-message recipients first. Parsing errors here are logged
	// but not fatal — we still try to insert the raw bytes so that no
	// abuse complaint is silently dropped just because a sender's
	// MIME is malformed.
	var roleSubject string
	if len(s.roleRecipients) > 0 {
		if msg, perr := mail.ReadMessage(bytes.NewReader(rawMessage)); perr == nil {
			roleSubject = msg.Header.Get("Subject")
		} else {
			slog.Warn("role_message parse subject", "error", perr)
		}
	}
	var roleSucceeded, roleFailed int
	for _, rcpt := range s.roleRecipients {
		if _, err := s.receiver.adminStore.InsertRoleMessage(ctx, rcpt, s.from, roleSubject, rawMessage); err != nil {
			slog.Error("role_message insert", "from", gateway.RedactEmail(s.from), "to", rcpt, "error", err)
			roleFailed++
			continue
		}
		roleSucceeded++
		slog.Info("role_message captured", "to", rcpt, "from", gateway.RedactEmail(s.from), "size", len(rawMessage))
	}

	// unusable counts targets that can never receive (no usable key), and
	// tooLarge targets whose queue message cannot fit even with its parts in
	// blob storage: retrying cannot help, so they do not make the reply 451
	// (BMA-79, BMA-81).
	var succeeded, failed, unusable, tooLarge int
	// Expand each accepted recipient to its delivery targets: a group address
	// (ADR-010/011) fans out to all member mailboxes; an alias/exact resolves to
	// one. Each target is delivered + encrypted individually. Dedup so a member
	// addressed both directly and via a group gets a single copy.
	delivered := make(map[string]bool)
	for _, rcpt := range s.recipients {
		targets, rerr := s.receiver.authStore.ResolveRecipientAddresses(ctx, rcpt)
		if rerr != nil || len(targets) == 0 {
			targets = []string{rcpt} // shouldn't happen (RCPT was accepted); be safe
		}
		for _, target := range targets {
			if delivered[target] {
				continue
			}
			delivered[target] = true
			err := withTargetBudget(func(tctx context.Context) error {
				return s.receiver.pipeline.ProcessMessage(tctx, s.from, target, bytes.Clone(rawMessage), clientIP, s.helo)
			})
			if err != nil {
				slog.Error("pipeline error", "from", gateway.RedactEmail(s.from), "to", gateway.RedactEmail(target), "error", err)
				switch {
				case errors.Is(err, errNoUsableKey):
					unusable++
				case errors.Is(err, errMessageTooLarge):
					tooLarge++
				default:
					failed++
				}
			} else {
				succeeded++
			}
		}
	}

	// E2E private group delivery (ADR-012): encrypt once to the group key and
	// fan the ciphertext to members. Separate from the user/alias path above, so
	// normal mail is unaffected. A group address never overlaps a user mailbox.
	var groupSucceeded int
	for _, rcpt := range s.groupRecipients {
		g, gErr := s.receiver.groupStore.GetGroupByAddress(ctx, rcpt)
		if gErr != nil || g == nil {
			slog.Error("group resolve at delivery", "to", rcpt, "error", gErr)
			failed++
			continue
		}
		// Pass the direct To/Cc recipients of this same delivery so members who
		// already got a personal copy (or the sender themselves) aren't fanned a
		// duplicate (Gmail-style ingestion dedup).
		err := withTargetBudget(func(tctx context.Context) error {
			return s.receiver.pipeline.ProcessGroupMessage(tctx, s.from, g, bytes.Clone(rawMessage), clientIP, s.helo, s.recipients...)
		})
		if err != nil {
			slog.Error("group pipeline error", "from", gateway.RedactEmail(s.from), "group", rcpt, "error", err)
			switch {
			case errors.Is(err, errNoUsableKey):
				unusable++
			case errors.Is(err, errMessageTooLarge):
				tooLarge++
			default:
				failed++
			}
		} else {
			groupSucceeded++
		}
	}

	// Any recipient (mail, role, or group) that failed means 451, so the
	// sender's MTA retries, even when other recipients got the mail: a 250
	// would lose it for the failed ones (BMA-79). On retry, mailboxes that
	// already have the mail are deduped by Message-ID in the worker; a role
	// address that succeeded stores its role message again.
	if failed > 0 || roleFailed > 0 {
		return &gosmtp.SMTPError{
			Code:    451,
			Message: "temporary processing error",
		}
	}
	if succeeded == 0 && roleSucceeded == 0 && groupSucceeded == 0 {
		// Nothing was delivered. If only unusable recipients failed, a retry
		// cannot help: bounce now instead of after days of 451s.
		if tooLarge > 0 {
			return &gosmtp.SMTPError{
				Code:         552,
				EnhancedCode: gosmtp.EnhancedCode{5, 3, 4},
				Message:      "message too big for system",
			}
		}
		if unusable > 0 {
			return &gosmtp.SMTPError{
				Code:         550,
				EnhancedCode: gosmtp.EnhancedCode{5, 2, 1},
				Message:      "the email account that you tried to reach is disabled and not accepting messages",
			}
		}
		return &gosmtp.SMTPError{
			Code:    451,
			Message: "temporary processing error",
		}
	}
	if unusable > 0 {
		slog.Warn("delivery skipped recipients without a usable key", "count", unusable)
	}
	if tooLarge > 0 {
		slog.Warn("delivery skipped recipients whose queue message is too large", "count", tooLarge)
	}

	return nil
}

// Reset implements gosmtp.Session — handles RSET.
func (s *session) Reset() {
	s.from = ""
	s.recipients = nil
	s.roleRecipients = nil
	s.groupRecipients = nil
}

// Logout implements gosmtp.Session — handles QUIT.
func (s *session) Logout() error {
	return nil
}

// containsControlChars reports whether s contains any ASCII control characters
// (\x00-\x1F or \x7F). Used to reject malformed SMTP addresses per RFC 5321.
func containsControlChars(s string) bool {
	for _, c := range s {
		if c <= 0x1F || c == 0x7F {
			return true
		}
	}
	return false
}

// stripAngleBrackets removes angle brackets from an email address.
func stripAngleBrackets(addr string) string {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, "<") && strings.HasSuffix(addr, ">") {
		addr = addr[1 : len(addr)-1]
	}
	return addr
}
