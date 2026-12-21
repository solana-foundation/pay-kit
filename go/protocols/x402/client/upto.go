package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	x402 "github.com/solana-foundation/pay-kit/go/protocols/x402"
)

// UptoRPC is the RPC surface the upto client reads: one getLatestBlockhash
// when the challenge omits a hint, and isBlockhashValid to confirm a
// recentBlockhash hint is live on the client's own cluster.
type UptoRPC interface {
	GetLatestBlockhash(context.Context, rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error)
	IsBlockhashValid(context.Context, solana.Hash, rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error)
}

// UptoBuildOptions are the client-side build parameters.
type UptoBuildOptions struct {
	// RPC serves the cluster the client pays on. Nil trusts the challenge
	// hints, which must then both be present.
	RPC UptoRPC
	// MaxTransactionVersion is the highest message version the signer
	// signs; nil signs every version.
	MaxTransactionVersion *txv1.Version
}

func invalidChallenge(format string, args ...any) error {
	return &x402.UptoError{Reason: x402.UptoRejectInvalidChallenge, Message: "x402 client: invalid upto challenge: " + fmt.Sprintf(format, args...)}
}

func challengeKey(value, label string) (solana.PublicKey, error) {
	if value == "" {
		return solana.PublicKey{}, invalidChallenge("missing %s", label)
	}
	key, err := solana.PublicKeyFromBase58(value)
	if err != nil {
		return solana.PublicKey{}, invalidChallenge("invalid %s %q: %v", label, value, err)
	}
	return key, nil
}

// saltForNonce derives the channel salt from the request nonce, so
// rebuilding the payment for the same request against the same challenge
// yields the same channel rather than a second deposit; random when the
// caller supplied none. Same derivation as the Rust kit.
func saltForNonce(nonce string) (uint64, error) {
	if nonce == "" {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, fmt.Errorf("x402 client: random salt: %w", err)
		}
		return binary.LittleEndian.Uint64(raw[:]), nil
	}
	digest := sha256.Sum256(append([]byte("x402-upto-salt\x00"), nonce...))
	return binary.LittleEndian.Uint64(digest[:8]), nil
}

// openMemo is extra.memo when declared, else a fresh random nonce of
// minMemoNonceBytes CSPRNG bytes, hex encoded ("Clients MUST include a Memo
// instruction containing either the value of extra.memo (when present) or a
// random nonce (at least 16 bytes, hex-encoded)").
func openMemo(declared string) (string, error) {
	if declared != "" {
		if len(declared) > x402.MaxUptoOpenMemoBytes {
			return "", invalidChallenge("extra.memo is %d bytes, over the %d-byte maximum", len(declared), x402.MaxUptoOpenMemoBytes)
		}
		return declared, nil
	}
	var raw [minMemoNonceBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("x402 client: random memo nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

const minMemoNonceBytes = 16

// uptoChallenge is a challenge offer the client can honour.
type uptoChallenge struct {
	maxAmount          uint64
	mint, payTo        solana.PublicKey
	feePayer           solana.PublicKey
	receiverAuthorizer solana.PublicKey
	tokenProgram       solana.PublicKey
	withdrawDelay      uint32
	version            txv1.Version
}

func parseUptoChallenge(requirements *x402.UptoRequirements, maxVersion *txv1.Version) (uptoChallenge, error) {
	var c uptoChallenge
	var err error
	max, err := strconv.ParseUint(requirements.Amount, 10, 64)
	if err != nil {
		return c, invalidChallenge("invalid upto amount %q: %v", requirements.Amount, err)
	}
	c.maxAmount = max
	for _, field := range []struct {
		value, label string
		dst          *solana.PublicKey
	}{
		{requirements.Asset, "asset mint", &c.mint},
		{requirements.PayTo, "payTo", &c.payTo},
		{requirements.Extra.FeePayer, "extra.feePayer", &c.feePayer},
		{requirements.Extra.ReceiverAuthorizer, "extra.receiverAuthorizer", &c.receiverAuthorizer},
	} {
		if *field.dst, err = challengeKey(field.value, field.label); err != nil {
			return c, err
		}
	}
	if requirements.Extra.WithdrawDelay == 0 {
		return c, invalidChallenge("requirement missing extra.withdrawDelay (it must be greater than zero)")
	}
	c.withdrawDelay = requirements.Extra.WithdrawDelay
	c.tokenProgram = solana.TokenProgramID
	if requirements.Extra.TokenProgram != "" {
		if c.tokenProgram, err = challengeKey(requirements.Extra.TokenProgram, "extra.tokenProgram"); err != nil {
			return c, err
		}
	}
	advertised, present, err := requirements.Extra.Versions()
	if err != nil {
		return c, invalidChallenge("%v", err)
	}
	if c.version, err = txv1.Negotiate(txv1.Accepted(advertised, present), maxVersion); err != nil {
		return c, &x402.UptoError{Reason: x402.UptoRejectUnsupportedVersion, Message: err.Error()}
	}
	return c, nil
}

// resolveLifetime returns the blockhash and openSlot: the challenge hints
// when both are present, else one getLatestBlockhash supplies the missing
// value(s). A recentBlockhash hint is signed only once the client's RPC
// confirms it is live there: a hash from another cluster would open the
// channel on that cluster instead.
func resolveLifetime(ctx context.Context, extra x402.UptoExtra, client UptoRPC) (solana.Hash, uint64, error) {
	var hint *solana.Hash
	if extra.RecentBlockhash != "" {
		parsed, err := solana.HashFromBase58(extra.RecentBlockhash)
		if err != nil {
			return solana.Hash{}, 0, invalidChallenge("invalid extra.recentBlockhash: %v", err)
		}
		hint = &parsed
	}
	if hint != nil && extra.RecentSlot != nil {
		if client != nil {
			valid, err := client.IsBlockhashValid(ctx, *hint, rpc.CommitmentConfirmed)
			if err != nil {
				return solana.Hash{}, 0, fmt.Errorf("x402 client: isBlockhashValid: %w", err)
			}
			if valid == nil || !valid.Value {
				return solana.Hash{}, 0, invalidChallenge("challenge recentBlockhash %s is not a live blockhash on the client's cluster", *hint)
			}
		}
		return *hint, uint64(*extra.RecentSlot), nil
	}
	if client == nil {
		return solana.Hash{}, 0, errors.New("x402 client: requirement missing extra.recentBlockhash/extra.recentSlot and no rpc")
	}
	latest, err := client.GetLatestBlockhash(ctx, rpc.CommitmentConfirmed)
	if err != nil || latest == nil || latest.Value == nil {
		return solana.Hash{}, 0, fmt.Errorf("x402 client: getLatestBlockhash: %v", err)
	}
	blockhash, slot := latest.Value.Blockhash, latest.Context.Slot
	if hint != nil {
		blockhash = *hint
	}
	if extra.RecentSlot != nil {
		slot = uint64(*extra.RecentSlot)
	}
	return blockhash, slot, nil
}

// BuildUptoPayload derives the payment-channel open and assembles the upto
// authorization payload. The open names extra.feePayer as transaction fee
// payer, rent payer and zero-share channel payee, and
// extra.receiverAuthorizer as the authorized voucher signer only. nonce
// identifies the logical request and seeds the channel salt (empty draws a
// random salt). The open carries one Memo: extra.memo when declared, else a
// random hex nonce. It is built in the highest version
// extra.transactionVersions advertises that the signer signs.
func BuildUptoPayload(
	ctx context.Context,
	signer solanatx.Signer,
	requirements *x402.UptoRequirements,
	expiresAt int64,
	nonce string,
	options UptoBuildOptions,
) (*x402.UptoPayload, error) {
	challenge, err := parseUptoChallenge(requirements, options.MaxTransactionVersion)
	if err != nil {
		return nil, err
	}
	memo, err := openMemo(requirements.Extra.Memo)
	if err != nil {
		return nil, err
	}
	blockhash, openSlot, err := resolveLifetime(ctx, requirements.Extra, options.RPC)
	if err != nil {
		return nil, err
	}
	salt, err := saltForNonce(nonce)
	if err != nil {
		return nil, err
	}
	programID := paymentchannels.ProgramPubkey()
	channel, _, err := paymentchannels.FindChannelPDAForProgram(signer.PublicKey(), challenge.feePayer, challenge.mint,
		challenge.receiverAuthorizer, salt, openSlot, programID)
	if err != nil {
		return nil, fmt.Errorf("x402 client: find channel PDA: %w", err)
	}
	openIx, err := paymentchannels.BuildOpenInstruction(paymentchannels.OpenChannelParams{
		Payer: signer.PublicKey(), RentPayer: challenge.feePayer, Payee: challenge.feePayer, Mint: challenge.mint,
		AuthorizedSigner: challenge.receiverAuthorizer, Salt: salt, OpenSlot: openSlot, Deposit: challenge.maxAmount,
		GracePeriod: challenge.withdrawDelay, TokenProgram: challenge.tokenProgram, ProgramID: programID,
		// Always explicit: the payee seat is held by the fee payer with a
		// zero implicit remainder, so 100% of settled funds go to payTo.
		Recipients: []paymentchannels.Distribution{{Recipient: challenge.payTo, Bps: 10_000}},
	})
	if err != nil {
		return nil, fmt.Errorf("x402 client: build open instruction: %w", err)
	}
	memoIx, err := solanatx.BuildMemoInstruction(memo)
	if err != nil {
		return nil, fmt.Errorf("x402 client: build memo instruction: %w", err)
	}
	wire, err := buildOpenWire(signer, challenge, []solana.Instruction{openIx, memoIx}, blockhash)
	if err != nil {
		return nil, err
	}
	validAfter := int64(0)
	if requirements.Extra.ValidAfter != nil {
		validAfter = *requirements.Extra.ValidAfter
	}
	return &x402.UptoPayload{
		From: signer.PublicKey().String(), MaxAmount: strconv.FormatUint(challenge.maxAmount, 10),
		ExpiresAt: expiresAt, ValidAfter: validAfter, Nonce: strconv.FormatUint(salt, 10), ChannelID: channel.String(),
		Deposit: strconv.FormatUint(challenge.maxAmount, 10), AuthorizedSigner: challenge.receiverAuthorizer.String(),
		OpenSlot: strconv.FormatUint(openSlot, 10), OpenTransaction: base64.StdEncoding.EncodeToString(wire),
	}, nil
}

// buildOpenWire compiles the open in the negotiated version and signs the
// payer slot only; the fee payer co-signs before broadcast. A version-1
// open carries its budget in the header: the runtime default for its
// instructions, capped at the open's compute unit ceiling.
func buildOpenWire(signer solanatx.Signer, challenge uptoChallenge, instructions []solana.Instruction, blockhash solana.Hash) ([]byte, error) {
	if challenge.version == txv1.Version0 {
		tx, err := solanatx.NewV0Transaction(instructions, blockhash, solana.TransactionPayer(challenge.feePayer))
		if err != nil {
			return nil, fmt.Errorf("x402 client: build transaction: %w", err)
		}
		if err := solanatx.SignTransaction(tx, signer); err != nil {
			return nil, fmt.Errorf("x402 client: sign: %w", err)
		}
		return tx.MarshalBinary()
	}
	limit := txv1.RuntimeDefaultUnitLimit(len(instructions))
	if limit > x402.UptoOpenMaxComputeUnitLimit {
		limit = x402.UptoOpenMaxComputeUnitLimit
	}
	tx, err := txv1.CompileV1(challenge.feePayer, instructions, blockhash, txv1.V1BudgetConfig(limit, 0))
	if err != nil {
		return nil, fmt.Errorf("x402 client: build transaction: %w", err)
	}
	sign := func(message []byte) ([]byte, error) {
		signature, err := signer.Sign(message)
		return signature[:], err
	}
	if err := tx.SignSlot(signer.PublicKey(), sign); err != nil {
		return nil, fmt.Errorf("x402 client: sign: %w", err)
	}
	return tx.Encode(), nil
}

func EncodeUptoHeader(requirements *x402.UptoRequirements, payload *x402.UptoPayload) (string, error) {
	accepted, err := json.Marshal(requirements)
	if err != nil {
		return "", fmt.Errorf("x402 client: marshal accepted entry: %w", err)
	}
	envelope := x402.UptoSignatureEnvelope{
		X402Version: x402Version,
		Accepted:    accepted,
		Payload:     *payload,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return "", fmt.Errorf("x402 client: marshal envelope: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// BuildUptoHeader builds and encodes the upto authorization header; see
// BuildUptoPayload.
func BuildUptoHeader(
	ctx context.Context,
	signer solanatx.Signer,
	requirements *x402.UptoRequirements,
	expiresAt int64,
	nonce string,
	options UptoBuildOptions,
) (string, error) {
	payload, err := BuildUptoPayload(ctx, signer, requirements, expiresAt, nonce, options)
	if err != nil {
		return "", err
	}
	return EncodeUptoHeader(requirements, payload)
}

func ParseUptoChallenge(h http.Header, body []byte) (*x402.UptoRequirements, bool) {
	var envelope x402.UptoRequiredEnvelope
	if v := h.Get(paymentRequiredHeader); v != "" {
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, false
		}
		if err := json.Unmarshal(decoded, &envelope); err != nil {
			return nil, false
		}
	} else if len(body) > 0 {
		if err := json.Unmarshal(body, &envelope); err != nil {
			return nil, false
		}
	} else {
		return nil, false
	}
	for _, req := range envelope.Accepts {
		if req.Scheme == x402.UptoScheme {
			return &req, true
		}
	}
	return nil, false
}
