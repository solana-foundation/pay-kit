package main

// The session client open build (input.sessionOpenBuild), mirroring the
// Rust vector runner's `build` (rust/crates/kit/examples/vector_runner/
// session.rs): the challenge request is parsed with the SDK's wire type, the
// challenged blockhash is proven over input.rpcUrl, and the SDK opener
// builds with the vector's deposit and salt. Every refusal is the SDK's.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// sessionOpenBuildInput is input.sessionOpenBuild.
type sessionOpenBuildInput struct {
	Request json.RawMessage     `json:"request"`
	Deposit intents.DecimalU64  `json:"deposit"`
	Salt    *intents.DecimalU64 `json:"salt"`
}

// runSessionOpenBuild drives input.sessionOpenBuild through the SDK opener.
func runSessionOpenBuild(vector Vector) RunnerResult {
	action, err := sessionOpenBuild(vector.Input)
	if errors.Is(err, client.ErrChannelVersionNotBuildable) {
		return RunnerResult{ID: vector.ID, Outcome: "unsupported-mode", Error: "unsupported-mode: " + err.Error()}
	}
	if err != nil {
		return RunnerResult{ID: vector.ID, Outcome: "reject", Error: err.Error(), RejectCode: sessionBuildCode(err)}
	}
	return RunnerResult{ID: vector.ID, Outcome: "accept", SessionCredential: action}
}

// sessionOpenBuild returns the open action JSON the SDK builds.
func sessionOpenBuild(in VectorInput) (string, error) {
	var params sessionOpenBuildInput
	if err := json.Unmarshal(in.SessionOpenBuild, &params); err != nil {
		return "", fmt.Errorf("invalid sessionOpenBuild input: %w", err)
	}
	var request intents.SessionRequest
	if err := json.Unmarshal(params.Request, &request); err != nil {
		return "", core.WrapError(core.ErrCodeInvalidChallenge, "invalid challenge", err)
	}
	payer, err := newLocalSigner(in.SignerSecretKey)
	if err != nil {
		return "", err
	}
	session, err := newLocalSigner(in.SessionSignerSecretKey)
	if err != nil {
		return "", fmt.Errorf("sessionSignerSecretKey: %w", err)
	}
	rpcClient, err := sdkRPC(in)
	if err != nil {
		return "", err
	}
	blockhash, err := client.VerifyOpenBlockhash(context.Background(), rpcClient, request)
	if err != nil {
		return "", err
	}
	options := client.PaymentChannelSessionOpenOptions{}
	if params.Salt != nil {
		salt := uint64(*params.Salt)
		options.Open.Salt = &salt
	}
	if in.SignerMaxTransactionVersion != nil {
		version := intents.TransactionVersion(*in.SignerMaxTransactionVersion)
		options.Open.MaxTransactionVersion = &version
	}
	opened, err := client.CreatePaymentChannelSessionOpener(
		request, payer, session, blockhash, client.ClientSignedOpen(uint64(params.Deposit)), options)
	if err != nil {
		return "", err
	}
	action, err := json.Marshal(opened.Action)
	if err != nil {
		return "", fmt.Errorf("encode open action: %w", err)
	}
	return string(action), nil
}

// sessionBuildCode is the shared code of an SDK client refusal (mirrors
// build_code_for in the Rust runner): no buildable advertised version, else
// the SDK's structured invalid-challenge code.
func sessionBuildCode(err error) string {
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "advertises no transaction version") || strings.Contains(message, "signs up to version") {
		return "unsupported-version"
	}
	var sdkErr *core.Error
	if errors.As(err, &sdkErr) && sdkErr.Code == core.ErrCodeInvalidChallenge {
		return "invalid-challenge"
	}
	return ""
}
