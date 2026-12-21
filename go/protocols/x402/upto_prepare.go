package x402

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// DefaultUptoMaxTimeoutSeconds is the completion window a route advertises
// as maxTimeoutSeconds by default.
const DefaultUptoMaxTimeoutSeconds = 300

// UptoRoute is what a server offers on one upto route.
type UptoRoute struct {
	// Network is the CAIP-2 network or a cluster name (devnet, mainnet, ...).
	Network string
	// AmountBaseUnits is the authorized maximum in token base units.
	AmountBaseUnits uint64
	Asset           string
	TokenProgram    string
	PayTo           string
	// FeePayer sponsors the fee and rent and holds the zero-share payee seat.
	FeePayer string
	// ReceiverAuthorizer signs settlement vouchers.
	ReceiverAuthorizer   string
	WithdrawDelaySeconds uint32
	MaxTimeoutSeconds    uint64
	// Memo is the seller-declared extra.memo; empty declares none.
	Memo string
	// TransactionVersions is the accepted open message-version set; nil
	// accepts version 0 only and advertises nothing.
	TransactionVersions []txv1.Version
}

// UptoRouteMemo is the memo a route-bound challenge declares for route (a
// canonical request identity such as "GET /reports?id=7"): the payer signs
// it into the open, so the authorization only verifies for that route. Same
// value as the Rust kit's X402Upto::route_memo.
func UptoRouteMemo(route string) string {
	digest := sha256.Sum256(append([]byte("x402-upto-route\x00"), route...))
	return "x402-upto:" + hex.EncodeToString(digest[:16])
}

// AcceptedVersions is the route's accepted open message-version set.
func (r UptoRoute) AcceptedVersions() []txv1.Version {
	return txv1.AcceptedVersions(r.TransactionVersions, r.TransactionVersions != nil)
}

// Requirements is the route's upto PaymentRequirements without build hints
// (recentBlockhash and recentSlot are stamped at challenge time).
func (r UptoRoute) Requirements() (UptoRequirements, error) {
	if r.WithdrawDelaySeconds == 0 {
		return UptoRequirements{}, uptoFail(UptoRejectInvalidChallenge, "x402 upto withdrawDelay must be greater than zero")
	}
	extra := UptoExtra{
		TokenProgram:       r.TokenProgram,
		FeePayer:           r.FeePayer,
		ReceiverAuthorizer: r.ReceiverAuthorizer,
		WithdrawDelay:      r.WithdrawDelaySeconds,
		Memo:               r.Memo,
	}
	// Advertise nothing when only the default version is accepted, so the
	// wire shape is unchanged for version-0-only servers.
	if accepted := r.AcceptedVersions(); len(accepted) != 1 || accepted[0] != txv1.V0 {
		// []uint8 would marshal as base64: list the versions as integers.
		numbers := make([]int, len(accepted))
		for i, v := range accepted {
			numbers[i] = int(v)
		}
		raw, err := json.Marshal(numbers)
		if err != nil {
			return UptoRequirements{}, err
		}
		extra.TransactionVersions = raw
	}
	return UptoRequirements{
		Scheme:            UptoScheme,
		Network:           normalizeNetwork(r.Network),
		Amount:            strconv.FormatUint(r.AmountBaseUnits, 10),
		Asset:             r.Asset,
		PayTo:             r.PayTo,
		MaxTimeoutSeconds: r.MaxTimeoutSeconds,
		Extra:             extra,
	}, nil
}

// UptoOpenPolicy is the sponsor's side of the deposit settle.
type UptoOpenPolicy struct {
	FeePayer           solana.PublicKey
	ReceiverAuthorizer solana.PublicKey
	// AcceptedVersions is the accepted open message-version set.
	AcceptedVersions          []txv1.Version
	MaxChannelLifetimeSeconds uint64
	// ProgramID is the payment-channels program; zero is the canonical one.
	ProgramID solana.PublicKey
	// NowSeconds is the verifier's clock (Unix seconds).
	NowSeconds int64
	// RecentSlot is the challenged slot; nil reads it from the RPC, and a
	// failed read skips only the freshness-window check (the PDA bind still
	// holds and the program enforces the window at broadcast).
	RecentSlot *uint64
}

// PreparedUptoOpen is a client authorization that passed every
// pre-broadcast check. Only PrepareUptoOpen builds one, so holding it is
// proof the checks ran.
type PreparedUptoOpen struct {
	Transaction  *txv1.Transaction
	Requirements UptoRequirements
	Payload      ParsedUptoPayload
	Payer        solana.PublicKey
	Payee        solana.PublicKey
	ChannelID    solana.PublicKey
	Mint         solana.PublicKey
	TokenProgram solana.PublicKey
	ProgramID    solana.PublicKey
	MaxAmount    uint64
	Distribution []paymentchannels.Distribution
}

type uptoEnvelope struct {
	accepted json.RawMessage
	payload  ParsedUptoPayload
}

func decodeUptoEnvelope(header string) (uptoEnvelope, error) {
	decoded, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return uptoEnvelope{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payment signature: base64: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(decoded, &fields); err != nil || fields == nil {
		return uptoEnvelope{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payment signature: the envelope must be an object")
	}
	if _, err := strconv.ParseUint(string(bytes.TrimSpace(fields["x402Version"])), 10, 64); err != nil {
		return uptoEnvelope{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payment signature: x402Version must be an unsigned integer")
	}
	accepted, ok := fields["accepted"]
	if !ok {
		return uptoEnvelope{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payment signature: missing field `accepted`")
	}
	rawPayload, ok := fields["payload"]
	if !ok {
		return uptoEnvelope{}, uptoFail(UptoRejectInvalidPayload, "invalid upto payment signature: missing field `payload`")
	}
	payload, err := ParseUptoPayload(rawPayload)
	if err != nil {
		return uptoEnvelope{}, err
	}
	var scheme struct {
		Scheme string `json:"scheme"`
	}
	if json.Unmarshal(accepted, &scheme) != nil || scheme.Scheme != UptoScheme {
		return uptoEnvelope{}, uptoFail(UptoRejectAcceptedMismatch, "invalid payload type: %q", scheme.Scheme)
	}
	return uptoEnvelope{accepted: accepted, payload: payload}, nil
}

func parsePubkey(value, label string) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, uptoFail(UptoRejectInvalidPayload, "invalid %s: %v", label, err)
	}
	return key, nil
}

// PrepareUptoOpen runs every check a sponsor makes before co-signing the
// client's open (Phase 3 steps 0 to 7 and the openTransaction acceptance
// policy): decode the envelope and payload, match accepted against offered,
// verify the payload, confirm the channel PDA holds no account, validate the
// open transaction and the payer's signature.
func PrepareUptoOpen(ctx context.Context, rpcClient solanatx.RPCClient, header string, offered []UptoRequirements, policy UptoOpenPolicy) (*PreparedUptoOpen, error) {
	envelope, err := decodeUptoEnvelope(header)
	if err != nil {
		return nil, err
	}
	requirements, err := matchOfferedUpto(offered, envelope.accepted)
	if err != nil {
		return nil, err
	}
	payload := envelope.payload
	if err := VerifyUptoPayload(payload, requirements, policy.ReceiverAuthorizer.String(), policy.NowSeconds, policy.MaxChannelLifetimeSeconds); err != nil {
		return nil, err
	}
	prepared, binding, err := uptoBinding(requirements, payload, policy)
	if err != nil {
		return nil, err
	}
	if payload.OpenTransaction == "" {
		return nil, uptoFail(UptoRejectInvalidPayload, "payment-channel asset transfer method requires openTransaction (pull)")
	}
	wire, err := base64.StdEncoding.DecodeString(payload.OpenTransaction)
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "invalid transaction: %v", err)
	}
	tx, err := txv1.Decode(wire)
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "invalid transaction: %v", err)
	}
	if err := ensureChannelAbsent(ctx, rpcClient, prepared.ChannelID); err != nil {
		return nil, err
	}
	binding.recentSlot = policy.RecentSlot
	if binding.recentSlot == nil {
		binding.recentSlot = challengedSlot(ctx, rpcClient)
	}
	if err := validateUptoOpen(tx, binding); err != nil {
		return nil, err
	}
	if err := verifyPayerSignature(tx, prepared.Payer); err != nil {
		return nil, err
	}
	prepared.Transaction = tx
	return prepared, nil
}

func uptoBinding(requirements UptoRequirements, payload ParsedUptoPayload, policy UptoOpenPolicy) (*PreparedUptoOpen, uptoOpenBinding, error) {
	mint, err := parsePubkey(requirements.Asset, "matched asset mint")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	if requirements.Extra.TokenProgram == "" {
		return nil, uptoOpenBinding{}, uptoFail(UptoRejectInvalidPayload, "matched requirement missing token program")
	}
	tokenProgram, err := parsePubkey(requirements.Extra.TokenProgram, "matched token program")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	payTo, err := parsePubkey(requirements.PayTo, "payTo")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	channelID, err := parsePubkey(payload.ChannelID, "channelId")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	payer, err := parsePubkey(payload.From, "payer")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	maxAmount, err := parseBaseUnits(payload.MaxAmount, "maxAmount")
	if err != nil {
		return nil, uptoOpenBinding{}, err
	}
	programID := policy.ProgramID
	if programID.IsZero() {
		programID = paymentchannels.ProgramPubkey()
	}
	// Always explicit: the payee seat is the fee payer with a zero implicit
	// remainder, so 100% of settled funds go to payTo.
	distribution := []paymentchannels.Distribution{{Recipient: payTo, Bps: 10_000}}
	var memo *string
	if requirements.Extra.Memo != "" {
		memo = &requirements.Extra.Memo
	}
	prepared := &PreparedUptoOpen{
		Requirements: requirements, Payload: payload, Payer: payer, Payee: policy.FeePayer,
		ChannelID: channelID, Mint: mint, TokenProgram: tokenProgram, ProgramID: programID,
		MaxAmount: maxAmount, Distribution: distribution,
	}
	binding := uptoOpenBinding{
		acceptedVersions: policy.AcceptedVersions, programID: programID, feePayer: policy.FeePayer,
		authorizedSigner: policy.ReceiverAuthorizer, payer: payer, mint: mint, tokenProgram: tokenProgram,
		channelID: channelID, maxAmount: maxAmount, withdrawDelay: requirements.Extra.WithdrawDelay,
		payloadNonce: payload.Nonce, payloadOpenSlot: payload.OpenSlot, expectedMemo: memo, recipients: distribution,
	}
	return prepared, binding, nil
}

// ensureChannelAbsent is Phase 3 step 4: deposit settle opens the channel
// itself, so an account already at the PDA is refused. A failed read is a
// refusal too.
func ensureChannelAbsent(ctx context.Context, rpcClient solanatx.RPCClient, channelID solana.PublicKey) error {
	info, err := rpcClient.GetAccountInfoWithOpts(ctx, channelID, &rpc.GetAccountInfoOpts{
		Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64,
	})
	if errors.Is(err, rpc.ErrNotFound) || (err == nil && (info == nil || info.Value == nil)) {
		return nil
	}
	if err != nil {
		return uptoFail(UptoRejectUnavailable, "channel account read failed: %v", err)
	}
	return uptoFail(UptoRejectChannelAlreadyOpen,
		"%s: channel %s already exists; deposit settle must open it", UptoErrorChannelAlreadyOpen, channelID)
}

// challengedSlot is the cluster's slot now, from one getLatestBlockhash, or
// nil when unknown.
func challengedSlot(ctx context.Context, rpcClient solanatx.RPCClient) *uint64 {
	out, err := rpcClient.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil || out == nil {
		return nil
	}
	slot := out.Context.Slot
	return &slot
}

// UptoSigner signs as the sponsor (fee payer) or the receiver authorizer.
type UptoSigner = uptoSigner

// CosignUptoOpen signs the fee-payer slot of a prepared open and returns the
// wire transaction once every required signature verifies.
func CosignUptoOpen(ctx context.Context, prepared *PreparedUptoOpen, signer UptoSigner) ([]byte, error) {
	if prepared == nil || prepared.Transaction == nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "a prepared open is required")
	}
	tx := prepared.Transaction
	key, err := solana.PublicKeyFromBase58(signer.Pubkey())
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "fee payer pubkey: %v", err)
	}
	if len(tx.Message.AccountKeys) == 0 || !tx.Message.AccountKeys[0].Equals(key) {
		return nil, uptoFail(UptoRejectInvalidPayload, "open transaction fee payer must be the advertised fee payer")
	}
	raw, err := signer.Sign(ctx, tx.Message.SignedBytes())
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "fee payer signing failed: %v", err)
	}
	if len(raw) != solana.SignatureLength {
		return nil, uptoFail(UptoRejectInvalidPayload, "fee payer signature is %d bytes, want %d", len(raw), solana.SignatureLength)
	}
	// WithSignature returns a copy: the prepared transaction stays as the
	// client sent it.
	signed, err := tx.WithSignature(0, solana.SignatureFromBytes(raw))
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "fee payer signing failed: %v", err)
	}
	if err := signed.VerifySignatures(); err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "open transaction signature verification failed: %v", err)
	}
	return signed.Bytes(), nil
}

// VerifyUptoOpenPreflight is the read-only verify preflight ("it MAY be
// offered as a read-only preflight of the same static checks"):
// PrepareUptoOpen plus the fee payer's co-signature on a copy, with nothing
// broadcast.
func VerifyUptoOpenPreflight(ctx context.Context, rpcClient solanatx.RPCClient, header string, offered []UptoRequirements, feePayer UptoSigner, policy UptoOpenPolicy) (*PreparedUptoOpen, error) {
	key, err := solana.PublicKeyFromBase58(feePayer.Pubkey())
	if err != nil {
		return nil, uptoFail(UptoRejectInvalidPayload, "fee payer pubkey: %v", err)
	}
	policy.FeePayer = key
	prepared, err := PrepareUptoOpen(ctx, rpcClient, header, offered, policy)
	if err != nil {
		return nil, err
	}
	if _, err := CosignUptoOpen(ctx, prepared, feePayer); err != nil {
		return nil, err
	}
	return prepared, nil
}

// normalizedUpto is a requirement reduced to the fields the scheme defines,
// build hints removed: both sides of the accepted match normalize the same
// way, so field order, informational extras and echoed hints do not matter.
type normalizedUpto struct {
	Scheme, Network, Amount, Asset, PayTo string
	MaxTimeoutSeconds                     uint64
	FeePayer, ReceiverAuthorizer          string
	WithdrawDelay                         uint64
	TokenProgram                          *string
	Versions                              []txv1.Version
	VersionsPresent                       bool
	ValidAfter                            *int64
	Memo                                  *string
}

func present(fields map[string]json.RawMessage, key string) (json.RawMessage, bool) {
	raw, ok := fields[key]
	if !ok || string(bytes.TrimSpace(raw)) == "null" {
		return nil, false
	}
	return raw, true
}

func invalidAccepted(format string, args ...any) error {
	return uptoFail(UptoRejectInvalidPayload, "invalid accepted requirement: "+format, args...)
}

func acceptedString(fields map[string]json.RawMessage, key string) (*string, error) {
	raw, ok := present(fields, key)
	if !ok {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, invalidAccepted("%s must be a string", key)
	}
	return &value, nil
}

func requiredString(fields map[string]json.RawMessage, key string) (string, error) {
	value, err := acceptedString(fields, key)
	if err != nil {
		return "", err
	}
	if value == nil {
		return "", invalidAccepted("missing field `%s`", key)
	}
	return *value, nil
}

func requiredUint(fields map[string]json.RawMessage, key string, bitSize int) (uint64, error) {
	raw, ok := present(fields, key)
	if !ok {
		return 0, invalidAccepted("missing field `%s`", key)
	}
	value, err := strconv.ParseUint(string(bytes.TrimSpace(raw)), 10, bitSize)
	if err != nil {
		return 0, invalidAccepted("%s %s is not an integer", key, raw)
	}
	return value, nil
}

func normalizeUpto(raw json.RawMessage) (normalizedUpto, error) {
	var top, extra map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return normalizedUpto{}, invalidAccepted("accepted must be an object")
	}
	rawExtra, ok := present(top, "extra")
	if !ok || json.Unmarshal(rawExtra, &extra) != nil || extra == nil {
		return normalizedUpto{}, invalidAccepted("missing field `extra`")
	}
	var n normalizedUpto
	var err error
	scheme, err := acceptedString(top, "scheme")
	if err != nil {
		return normalizedUpto{}, err
	}
	n.Scheme = UptoScheme
	if scheme != nil {
		n.Scheme = *scheme
	}
	for _, field := range []struct {
		fields map[string]json.RawMessage
		key    string
		dst    *string
	}{
		{top, "network", &n.Network}, {top, "amount", &n.Amount}, {top, "asset", &n.Asset}, {top, "payTo", &n.PayTo},
		{extra, "feePayer", &n.FeePayer}, {extra, "receiverAuthorizer", &n.ReceiverAuthorizer},
	} {
		if *field.dst, err = requiredString(field.fields, field.key); err != nil {
			return normalizedUpto{}, err
		}
	}
	if n.MaxTimeoutSeconds, err = requiredUint(top, "maxTimeoutSeconds", 64); err != nil {
		return normalizedUpto{}, err
	}
	if n.WithdrawDelay, err = requiredUint(extra, "withdrawDelay", 32); err != nil {
		return normalizedUpto{}, err
	}
	if err := normalizeUptoExtra(extra, &n); err != nil {
		return normalizedUpto{}, err
	}
	return n, nil
}

func normalizeUptoExtra(extra map[string]json.RawMessage, n *normalizedUpto) error {
	var err error
	if n.TokenProgram, err = acceptedString(extra, "tokenProgram"); err != nil {
		return err
	}
	if n.Memo, err = acceptedString(extra, "memo"); err != nil {
		return err
	}
	if n.Versions, n.VersionsPresent, err = txv1.ParseVersions(extra["transactionVersions"], "transactionVersions"); err != nil {
		return invalidAccepted("%v", err)
	}
	if raw, ok := present(extra, "validAfter"); ok {
		value, valid := i64FromJSON(raw)
		if !valid {
			return invalidAccepted("validAfter %s is not an integer", raw)
		}
		n.ValidAfter = &value
	}
	if raw, ok := present(extra, "recentSlot"); ok {
		if _, valid := slotFromJSON(raw); !valid {
			return invalidAccepted("recentSlot %s is not a u64", raw)
		}
	}
	for _, hint := range []string{"recentBlockhash", "lastValidBlockHeight"} {
		if _, err := acceptedString(extra, hint); err != nil {
			return err
		}
	}
	return nil
}

// matchOfferedUpto returns the offered requirement the client's accepted
// structurally matches, so the asset and token program the channel is bound
// to are never client-chosen.
func matchOfferedUpto(offered []UptoRequirements, accepted json.RawMessage) (UptoRequirements, error) {
	wanted, err := normalizeUpto(accepted)
	if err != nil {
		return UptoRequirements{}, err
	}
	for _, requirement := range offered {
		raw, err := json.Marshal(requirement)
		if err != nil {
			return UptoRequirements{}, uptoFail(UptoRejectInvalidPayload, "serialize offered requirement: %v", err)
		}
		candidate, err := normalizeUpto(raw)
		if err != nil {
			return UptoRequirements{}, err
		}
		if reflect.DeepEqual(candidate, wanted) {
			return requirement, nil
		}
	}
	return UptoRequirements{}, uptoFail(UptoRejectAcceptedMismatch, "credential's accepted does not match any offered currency option")
}
