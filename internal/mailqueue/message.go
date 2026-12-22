// Package mailqueue is the one definition of the mail messages that travel
// through the NATS queue, and of the helpers every producer and consumer uses
// to publish them and to handle their parts in blob storage.
//
// Two kinds of message use the queue:
//
//   - InboundMessage on mail.inbound.<tenant>: published by smtp-inbound for
//     received mail and by smtp-outbound for bounce notices; consumed by the
//     worker, which stores the message in a mailbox.
//   - OutboundMessage on mail.outbound.<tenant>: published by the backend
//     (user sends, auto-replies, system emails) and by smtp-inbound
//     (auto-replies); consumed by smtp-outbound, which delivers it by SMTP.
//
// The package is compiled into the smtp-inbound and smtp-outbound enclaves, so
// it stays small and has no database code. JSON field names are the wire
// format: producers and consumers of different builds run side by side during
// a deploy, and messages stay in the queue for up to 7 days, so a field may be
// added but never renamed or given a new meaning.
package mailqueue

import "time"

// InboundMessage is a received message for one mailbox. Everything about the
// content is encrypted to the recipient (or, for group mail, to the group).
//
// There are no per-field encrypted address envelopes on the wire. The full
// RFC 5322 header set is encrypted with the body (EncryptedHeaders), and the
// worker just stores it. The blind index lets the worker look up the sender
// without the cleartext address.
type InboundMessage struct {
	SenderBlindIndex string `json:"sender_blind_index,omitempty"`
	EncryptedHeaders []byte `json:"encrypted_headers,omitempty"`

	// Decisions made by smtp-inbound's in-enclave post-receive logic against
	// the cleartext sender. The worker applies them on insert.
	RuleMoveFolderID string   `json:"rule_move_folder_id,omitempty"` // UUID of the target folder, "" = no rule
	RuleLabelIDs     []string `json:"rule_label_ids,omitempty"`      // UUIDs of labels to add
	RuleMarkRead     bool     `json:"rule_mark_read,omitempty"`
	RuleMarkStarred  bool     `json:"rule_mark_starred,omitempty"`
	// There is no RuleDelete: smtp-inbound drops such a message before
	// publishing it.

	TenantID string `json:"tenant_id"`
	UserID   string `json:"user_id"`
	// Group delivery (ADR-012): when GroupID is set, the message is encrypted
	// to the group's shared key and is being fanned out to a member's mailbox.
	// GroupKeyEpoch is the group's key_epoch (stored in messages.key_epoch).
	GroupID       string `json:"group_id,omitempty"`
	GroupKeyEpoch int    `json:"group_key_epoch,omitempty"`

	EphemeralPubkey     []byte    `json:"ephemeral_pubkey"`
	EncryptedMessageKey []byte    `json:"encrypted_message_key"`
	EncryptedBody       []byte    `json:"encrypted_body"`
	EncryptedSubject    []byte    `json:"encrypted_subject"`
	SPFResult           string    `json:"spf_result"`
	DKIMResult          string    `json:"dkim_result"`
	DMARCResult         string    `json:"dmarc_result"`
	Receipt             []byte    `json:"receipt"`
	FolderAssignment    string    `json:"folder_assignment"` // "inbox" or "junk"
	ReceivedAt          time.Time `json:"received_at"`
	InReplyTo           string    `json:"in_reply_to,omitempty"`
	References          string    `json:"references,omitempty"`
	MessageID           string    `json:"message_id_header,omitempty"` // RFC 5322 Message-ID header
	EncryptionType      string    `json:"encryption_type"`             // "received", "pgp", "smime"
	PlaintextSubject    string    `json:"plaintext_subject,omitempty"` // no producer sets it today

	AutocryptAddr    string `json:"autocrypt_addr,omitempty"`
	AutocryptKeyData string `json:"autocrypt_key_data,omitempty"` // base64
	AutocryptPrefer  string `json:"autocrypt_prefer,omitempty"`

	// Attachments are unencrypted attachments from builds before the
	// in-enclave encryption. No producer sets them today; the worker still
	// accepts them.
	Attachments          []LegacyAttachment    `json:"attachments,omitempty"`
	EncryptedAttachments []EncryptedAttachment `json:"encrypted_attachments,omitempty"`

	// The original raw RFC 5322 message, encrypted, for View Source.
	EncryptedRawBody   []byte `json:"encrypted_raw_body,omitempty"`
	EncryptedRawKey    []byte `json:"encrypted_raw_key,omitempty"`
	RawEphemeralPubkey []byte `json:"raw_ephemeral_pubkey,omitempty"`
	RawBlobFormat      string `json:"raw_blob_format,omitempty"`
	EncryptedRawMeta   []byte `json:"encrypted_raw_meta,omitempty"`

	// Blob references (BMA-81). In a large message they replace the bytes
	// of the matching field, which is then empty; see SpillInbound and
	// FillInbound.
	EncryptedBodyRef    *BlobRef `json:"encrypted_body_ref,omitempty"`
	EncryptedRawBodyRef *BlobRef `json:"encrypted_raw_body_ref,omitempty"`
}

// EncryptedAttachment is an inbound attachment encrypted inside the smtp-inbound
// enclave. EncryptedData is encrypted to the recipient's key, and the metadata
// (filename, content type, content ID) is encrypted as the "subject" of the
// same envelope.
type EncryptedAttachment struct {
	EphemeralPubkey   []byte `json:"ephemeral_pubkey"`
	EncryptedKey      []byte `json:"encrypted_key"`
	EncryptedData     []byte `json:"encrypted_data"`
	EncryptedMetadata []byte `json:"encrypted_metadata"` // encrypted JSON: {"filename":"x","content_type":"y"}
	SizeBytes         int64  `json:"size_bytes"`

	// EncryptedDataRef replaces EncryptedData in a large message (BMA-81).
	EncryptedDataRef *BlobRef `json:"encrypted_data_ref,omitempty"`
}

// LegacyAttachment is an unencrypted inbound attachment (see
// InboundMessage.Attachments).
type LegacyAttachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	ContentID   string `json:"content_id,omitempty"` // MIME Content-ID for cid: references
	Data        []byte `json:"data"`
}

// OutboundMessage is one copy of an outgoing email for one envelope
// recipient. The "encrypted" fields hold base64 text; for EncryptionType
// "plaintext" that text is the readable subject and body.
type OutboundMessage struct {
	ToAddress           string   `json:"to_address"`
	SenderAddress       string   `json:"sender_address"`
	EncryptedBody       string   `json:"encrypted_body"`
	EncryptedSubject    string   `json:"encrypted_subject"`
	EncryptedMessageKey string   `json:"encrypted_message_key"`
	EphemeralPubkey     string   `json:"ephemeral_pubkey"`
	TenantID            string   `json:"tenant_id"`
	EncryptionType      string   `json:"encryption_type"` // "bmail", "pgp", "smime", "plaintext"
	RFCMessageID        string   `json:"rfc_message_id"`  // pre-generated RFC 5322 Message-ID
	InReplyTo           string   `json:"in_reply_to,omitempty"`
	SenderDisplayName   string   `json:"sender_display_name,omitempty"`
	AttachmentIDs       []string `json:"attachment_ids,omitempty"`
	SenderUserID        string   `json:"sender_user_id,omitempty"`
	SenderTier          string   `json:"sender_tier,omitempty"`           // free / mail / unlimited / business / enterprise; drives the outbound footer
	SenderAffiliateCode string   `json:"sender_affiliate_code,omitempty"` // affiliate code shown in the free-tier footer URL
	// PlaintextAttachments are attachments the sender's client decrypted for
	// an external recipient. Data is a blob key (see IsPartKey), or the
	// base64 content itself in messages from older builds.
	PlaintextAttachments []PlaintextAttachment `json:"plaintext_attachments,omitempty"`
	CcAddresses          []string              `json:"cc_addresses,omitempty"`
	ToAddresses          []string              `json:"to_addresses,omitempty"` // To header list; ToAddress is only the envelope recipient (BMA-40)
	// BodyFormat is "html" (default), "plain" or "calendar"; or "mime" with
	// EncryptionType "pgp": the body is a PGP-encrypted MIME entity, sent
	// as PGP/MIME (BMA-96).
	BodyFormat string `json:"body_format,omitempty"`
	// Attempt is set only by retry messages from older builds
	// (mail.outbound.retry.N). Retries are now redeliveries of the same
	// message (BMA-46).
	Attempt int `json:"attempt,omitempty"`
}

// BodyFormatMIME, with EncryptionType "pgp", marks an OutboundMessage whose
// body is a PGP-encrypted MIME entity carrying the subject, text and
// attachments; smtp-outbound sends it as PGP/MIME (RFC 3156, BMA-96).
const BodyFormatMIME = "mime"

// IsPGPMIME reports whether m is a PGP/MIME message.
func (m *OutboundMessage) IsPGPMIME() bool {
	return m.EncryptionType == "pgp" && m.BodyFormat == BodyFormatMIME
}

// PlaintextAttachment is an attachment of an OutboundMessage.
type PlaintextAttachment struct {
	AttachmentID string `json:"attachment_id"`
	Filename     string `json:"filename"`
	ContentType  string `json:"content_type"`
	Data         string `json:"data"` // blob key, or base64 content from older builds
}
