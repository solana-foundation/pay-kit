package main

// Session vectors (draft-solana-session-00): the wire round trips and the
// authentication message (canonical-bytes), the voucher verifier at a pinned
// clock, the session server's open/voucher/topUp/close/use processing
// (session_server.go) and the client's open builder (session_build.go).
//
// The testee passes each vector's input to the SDK unchanged
// (harness/AGENTS.md "Never put logic in the testee"): the SDK's wire types
// parse the input and the SDK's checks decide.

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/server"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// sessionWireInput is input.sessionWire: one wire value and its shape.
type sessionWireInput struct {
	Shape string          `json:"shape"`
	Value json.RawMessage `json:"value"`
}

// sessionAuthenticationMessageInput is input.sessionAuthenticationMessage.
type sessionAuthenticationMessageInput struct {
	ChallengeID string `json:"challengeId"`
	ChannelID   string `json:"channelId"`
	Payer       string `json:"payer"`
}

// runSession runs the session vectors; ok is false for every other vector.
func runSession(vector Vector) (result RunnerResult, ok bool) {
	in := vector.Input
	switch {
	case vector.Mode == "canonical-bytes" && in.SessionWire != nil:
		return canonicalResult(vector.ID, sessionWireBytes(in.SessionWire)), true
	case vector.Mode == "canonical-bytes" && in.SessionAuthenticationMessage != nil:
		return canonicalResult(vector.ID, sessionAuthenticationBytes(in.SessionAuthenticationMessage)), true
	case vector.Intent != "session":
		return RunnerResult{}, false
	case vector.Mode == "verify-transaction" && in.SessionServerVerify != nil:
		return runSessionServerVerify(vector), true
	case vector.Mode == "verify-transaction" && in.SessionOpenVerify != nil:
		return runSessionOpenVerify(vector), true
	case vector.Mode == "verify-transaction" && in.SessionVoucherVerify != nil:
		out, err := runSessionVoucherVerify(vector)
		if err != nil {
			return rejected(vector.ID, err), true
		}
		return out, true
	case vector.Mode == "build-transaction" && in.SessionOpenBuild != nil:
		return runSessionOpenBuild(vector), true
	case vector.Mode == "verify-transaction" || vector.Mode == "build-transaction":
		return RunnerResult{
			ID:      vector.ID,
			Outcome: "unsupported-mode",
			Error:   fmt.Sprintf("unsupported-mode: session %s input", vector.Mode),
		}, true
	default:
		return RunnerResult{}, false
	}
}

// canonicalExact is the outcome of a canonical-bytes computation.
type canonicalExact struct {
	bytes *ExactBytes
	err   error
}

func canonicalResult(id string, exact canonicalExact) RunnerResult {
	if exact.err != nil {
		return rejected(id, exact.err)
	}
	return RunnerResult{ID: id, Outcome: "accept", ExactBytes: exact.bytes}
}

// sessionWireBytes round-trips the wire value through the production parser
// and serializer, then JCS-canonicalizes it. A field the SDK renamed, dropped
// or retyped either fails the parse (reject) or diverges from the frozen
// canonical bytes.
func sessionWireBytes(raw json.RawMessage) canonicalExact {
	var in sessionWireInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return canonicalExact{err: fmt.Errorf("invalid sessionWire input: %w", err)}
	}
	var decoded any
	switch in.Shape {
	case "request":
		var request intents.SessionRequest
		if err := json.Unmarshal(in.Value, &request); err != nil {
			return canonicalExact{err: fmt.Errorf("invalid session payload: %w", err)}
		}
		decoded = request
	case "action":
		var action intents.SessionAction
		if err := json.Unmarshal(in.Value, &action); err != nil {
			return canonicalExact{err: fmt.Errorf("invalid session payload: %w", err)}
		}
		decoded = action
	default:
		return canonicalExact{err: fmt.Errorf("unknown sessionWire shape %q", in.Shape)}
	}
	canonical, err := wire.CanonicalJSON(decoded)
	if err != nil {
		return canonicalExact{err: fmt.Errorf("invalid session payload: %w", err)}
	}
	return canonicalExact{bytes: &ExactBytes{CanonicalJSON: string(canonical), Base64URL: wire.Base64URLEncode(canonical)}}
}

// sessionAuthenticationBytes is the message a payer signs to mint a reusable
// SessionAuthentication proof, built by the production SDK.
func sessionAuthenticationBytes(raw json.RawMessage) canonicalExact {
	var in sessionAuthenticationMessageInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return canonicalExact{err: fmt.Errorf("invalid sessionAuthenticationMessage input: %w", err)}
	}
	proof := intents.SessionAuthentication{
		Type:        intents.SessionAuthenticationProof,
		ChallengeID: in.ChallengeID,
		Payer:       in.Payer,
	}
	message, err := proof.MessageBytes(in.ChannelID)
	if err != nil {
		return canonicalExact{err: err}
	}
	return canonicalExact{bytes: &ExactBytes{CanonicalJSON: string(message), Base64URL: wire.Base64URLEncode(message)}}
}

// runSessionVoucherVerify signs one voucher with the vector key and drives
// the production verifier against a fresh channel at the pinned clock.
func runSessionVoucherVerify(vector Vector) (RunnerResult, error) {
	in := vector.Input.SessionVoucherVerify
	if len(vector.Input.SignerSecretKey) != ed25519.PrivateKeySize {
		return RunnerResult{}, fmt.Errorf("signerSecretKey must be %d bytes", ed25519.PrivateKeySize)
	}
	signer, err := newLocalSigner(vector.Input.SignerSecretKey)
	if err != nil {
		return RunnerResult{}, err
	}
	deposit, err := strconv.ParseUint(in.Deposit, 10, 64)
	if err != nil {
		return RunnerResult{}, fmt.Errorf("invalid deposit: %w", err)
	}
	expiresAt := in.ExpiresAt
	data := intents.VoucherData{ChannelID: in.ChannelID, CumulativeAmount: in.CumulativeAmount, ExpiresAt: &expiresAt}
	signed, err := intents.SignVoucher(data, signer)
	if err != nil {
		return RunnerResult{}, err
	}
	now := in.NowSeconds
	result := server.VerifyVoucherForChannel(server.VerifyVoucherArgs{
		State: server.ChannelState{
			ChannelID:        in.ChannelID,
			AuthorizedSigner: signer.PublicKey().String(),
			Deposit:          deposit,
		},
		Signed:                  signed,
		Deposit:                 deposit,
		SettlementWindowSeconds: in.SettlementWindowSeconds,
		NowSeconds:              &now,
	})
	switch result.Status {
	case server.VoucherVerifyAccepted:
		return RunnerResult{ID: vector.ID, Outcome: "accept"}, nil
	case server.VoucherVerifyRejected:
		out := RunnerResult{ID: vector.ID, Outcome: "reject", Error: fmt.Sprintf("%s: %s", result.Reason, result.Detail)}
		switch result.Reason {
		case server.VoucherRejectExpired:
			out.RejectCode = "voucher-expired"
		case server.VoucherRejectExpiryTooSoon:
			out.RejectCode = "voucher-expires-before-settlement"
		}
		return out, nil
	default:
		return RunnerResult{ID: vector.ID, Outcome: "reject", Error: "unexpected replay"}, nil
	}
}
