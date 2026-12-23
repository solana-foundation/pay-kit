package server

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"
	"github.com/gagliardetto/solana-go/rpc/jsonrpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	pcgen "github.com/solana-foundation/pay-kit/go/protocols/programs/paymentchannels"
)

// hasCode reports whether any *core.Error in err's chain carries code.
func hasCode(err error, code core.ErrorCode) bool {
	for current := err; current != nil; current = errors.Unwrap(current) {
		if coded, ok := current.(*core.Error); ok && coded.Code == code {
			return true
		}
	}
	return false
}

func TestNewSessionValidatesAndDefaultsOptions(t *testing.T) {
	base := SessionOptions{Recipient: sessionTestRecipient, Amount: 100, SecretKey: sessionMethodSecret, RPC: testutil.NewFakeRPC()}
	for name, mutate := range map[string]func(*SessionOptions){
		"no recipient":     func(o *SessionOptions) { o.Recipient = "" },
		"too many splits":  func(o *SessionOptions) { o.Splits = make([]Split, maxSplits+1) },
		"wrong decimals":   func(o *SessionOptions) { o.Decimals = 9 },
		"no secret":        func(o *SessionOptions) { o.SecretKey = "" },
		"unknown currency": func(o *SessionOptions) { o.Currency = "DOGE" },
	} {
		t.Setenv(secretKeyEnvVar, "")
		options := base
		mutate(&options)
		if _, err := NewSession(options); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The secret falls back to MPP_SECRET_KEY; currency and network default
	// to USDC on mainnet.
	t.Setenv(secretKeyEnvVar, "from-env")
	options := base
	options.SecretKey = ""
	session, err := NewSession(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Shutdown)
	if session.secretKey != "from-env" || session.currency == "" || session.core.config.Network != "mainnet" {
		t.Fatalf("defaults: secret %q currency %q network %q", session.secretKey, session.currency, session.core.config.Network)
	}
}

func TestSessionChallengeEchoesDescriptionAndExternalID(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	challenge, err := session.Challenge(ctx, SessionChallengeOptions{Description: "report", ExternalID: "order-7"})
	if err != nil {
		t.Fatal(err)
	}
	var request intents.SessionRequest
	if err := challenge.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	if request.Description == nil || *request.Description != "report" || request.ExternalID == nil || *request.ExternalID != "order-7" {
		t.Fatalf("request %+v", request)
	}
	if _, err := session.Challenge(ctx, SessionChallengeOptions{Amount: "1.5"}); err == nil {
		t.Fatal("a fractional amount override was accepted")
	}
}

// A challenge minted with this server's secret but for another method,
// intent, currency or recipient passes the HMAC; the pinned-field backstop
// must still refuse it before any action runs.
func TestVerifyCredentialPinsTheRouteFields(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	genuine, err := session.Challenge(ctx, SessionChallengeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	action := intents.NewCloseAction(intents.ClosePayload{ChannelID: sessionTestRecipient})
	reissue := func(method, intent string, request core.Base64URLJSON) core.PaymentChallenge {
		return core.NewChallengeWithSecretFull(sessionMethodSecret, genuine.Realm, core.NewMethodName(method),
			core.NewIntentName(intent), request, genuine.Expires, "", "", nil)
	}
	var request intents.SessionRequest
	if err := genuine.Request.Decode(&request); err != nil {
		t.Fatal(err)
	}
	withRequest := func(mutate func(*intents.SessionRequest)) core.Base64URLJSON {
		changed := request
		mutate(&changed)
		value, err := core.NewBase64URLJSONValue(changed)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	cases := map[string]struct {
		challenge core.PaymentChallenge
		code      core.ErrorCode
	}{
		"other method":    {reissue("tempo", "session", genuine.Request), core.ErrCodeChallengeRouteMismatch},
		"other intent":    {reissue("solana", "charge", genuine.Request), core.ErrCodeChallengeRouteMismatch},
		"other currency":  {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Currency = "PYUSD" })), core.ErrCodeChallengeRouteMismatch},
		"other recipient": {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Recipient = testutil.NewPrivateKey().PublicKey().String() })), core.ErrCodeRecipientMismatch},
		"bad amount":      {reissue("solana", "session", withRequest(func(r *intents.SessionRequest) { r.Amount = "-1" })), core.ErrCodeInvalidPayload},
	}
	for name, tc := range cases {
		_, err := session.VerifyCredential(ctx, credentialFor(t, tc.challenge, action), SessionChallengeOptions{}, "")
		if !hasCode(err, tc.code) {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
}

func TestVerifyCredentialRefusesAnOpenOnAnExpiredChallenge(t *testing.T) {
	ctx := context.Background()
	session := newTestSession(t, nil)
	expired, err := session.Challenge(ctx, SessionChallengeOptions{Expires: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	open := intents.NewOpenAction(intents.OpenPayload{ChannelID: sessionTestRecipient})
	if _, err := session.VerifyCredential(ctx, credentialFor(t, expired, open), SessionChallengeOptions{}, ""); !hasCode(err, core.ErrCodeChallengeExpired) {
		t.Fatalf("open on an expired challenge: %v", err)
	}
}

// The idle-close watchdog requests the close and settles the channel once;
// a second firing finds nothing to close and does not settle again.
func TestCloseOnIdleSettlesOnce(t *testing.T) {
	opened := newOpenedSession(t)
	ctx := context.Background()
	voucher, err := opened.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, opened.challenge, voucher), SessionChallengeOptions{}, ""); err != nil {
		t.Fatal(err)
	}
	fake := opened.session.rpc.(*testutil.FakeRPC)
	sentBefore := len(fake.Sent)
	opened.session.closeOnIdle(opened.channelID)
	state, err := opened.session.core.store.GetChannel(ctx, opened.channelID)
	if err != nil || state == nil || !state.Sealed || state.CloseRequestedAt == nil || state.SettledSignature == nil {
		t.Fatalf("after idle close: %+v %v", state, err)
	}
	if len(fake.Sent) != sentBefore+1 {
		t.Fatalf("idle close broadcast %d transactions, want 1", len(fake.Sent)-sentBefore)
	}
	opened.session.closeOnIdle(opened.channelID)
	if len(fake.Sent) != sentBefore+1 {
		t.Fatal("a second idle close settled again")
	}
	signature, err := opened.session.closeAndSettleChannel(ctx, opened.channelID)
	if err != nil || signature != *state.SettledSignature {
		t.Fatalf("settling a sealed channel returned %q %v, want the recorded signature", signature, err)
	}
	opened.session.closeOnIdle("unknown-channel")
}

// An idle close settles a recorded voucher that is still valid but no longer
// outlasts the settlement window.
func TestCloseOnIdleSettlesAVoucherInsideTheSettlementWindow(t *testing.T) {
	opened := newOpenedSession(t)
	ctx := context.Background()
	voucher, err := opened.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opened.session.VerifyCredential(ctx, credentialFor(t, opened.challenge, voucher), SessionChallengeOptions{}, ""); err != nil {
		t.Fatal(err)
	}
	window := intents.DefaultSessionExpiresAt
	opened.session.core.config.SettlementWindowSeconds = &window
	sentBefore := len(opened.fake.Sent)
	opened.session.closeOnIdle(opened.channelID)
	if len(opened.fake.Sent) != sentBefore+1 {
		t.Fatalf("idle close broadcast %d transactions, want 1", len(opened.fake.Sent)-sentBefore)
	}
	settled := opened.fake.Sent[sentBefore].Signatures[0].String()
	state, err := opened.session.core.store.GetChannel(ctx, opened.channelID)
	if err != nil || !state.Sealed || state.SettledSignature == nil || *state.SettledSignature != settled {
		t.Fatalf("after idle close: %+v %v, want sealed by %s", state, err, settled)
	}
}

// settlementRPC is the fake cluster whose latest blockhash is valid through
// height, which serves no account at finalized when finalizedMissing is set,
// refuses every send at preflight, leaving it unseen, when refuse is set, and
// runs polled, once, in place of the next status poll.
type settlementRPC struct {
	*testutil.FakeRPC
	height           uint64
	finalizedMissing bool
	refuse           bool
	polled           func() *rpc.SignatureStatusesResult
}

func (r *settlementRPC) SendTransactionWithOpts(ctx context.Context, tx *solana.Transaction, opts rpc.TransactionOpts) (solana.Signature, error) {
	if r.refuse {
		r.Statuses[tx.Signatures[0].String()] = nil
		return solana.Signature{}, preflightRefusal
	}
	return r.FakeRPC.SendTransactionWithOpts(ctx, tx, opts)
}

func (r *settlementRPC) GetLatestBlockhash(ctx context.Context, commitment rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error) {
	out, err := r.FakeRPC.GetLatestBlockhash(ctx, commitment)
	if err != nil {
		return nil, err
	}
	out.Value.LastValidBlockHeight = r.height
	return out, nil
}

func (r *settlementRPC) GetAccountInfoWithOpts(ctx context.Context, account solana.PublicKey, opts *rpc.GetAccountInfoOpts) (*rpc.GetAccountInfoResult, error) {
	if r.finalizedMissing && opts.Commitment == rpc.CommitmentFinalized {
		return nil, rpc.ErrNotFound
	}
	return r.FakeRPC.GetAccountInfoWithOpts(ctx, account, opts)
}

func (r *settlementRPC) GetSignatureStatuses(ctx context.Context, search bool, signatures ...solana.Signature) (*rpc.GetSignatureStatusesResult, error) {
	if polled := r.polled; polled != nil {
		r.polled = nil
		return &rpc.GetSignatureStatusesResult{Value: []*rpc.SignatureStatusesResult{polled()}}, nil
	}
	return r.FakeRPC.GetSignatureStatuses(ctx, search, signatures...)
}

// finalClose returns a close carrying a final voucher of 100.
func finalClose(t *testing.T, opened openedSession) *intents.ClosePayload {
	t.Helper()
	voucher, err := opened.client.VoucherAction(100)
	if err != nil {
		t.Fatal(err)
	}
	return &intents.ClosePayload{ChannelID: opened.channelID, Voucher: &voucher.Voucher.Voucher}
}

func TestCloseSettlementSurvivesACanceledRequest(t *testing.T) {
	opened := newOpenedSession(t)
	store := opened.session.core.store
	cluster := &settlementRPC{FakeRPC: opened.fake}
	opened.session.rpc = cluster
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sentBefore := len(opened.fake.Sent)
	var atPoll *ChannelState
	cluster.polled = func() *rpc.SignatureStatusesResult {
		cancel()
		atPoll, _ = store.GetChannel(context.Background(), opened.channelID)
		return nil
	}
	reference, err := opened.session.handleClose(ctx, finalClose(t, opened))
	if err != nil || len(opened.fake.Sent) != sentBefore+1 {
		t.Fatalf("close: %v, sent %d, want 1", err, len(opened.fake.Sent)-sentBefore)
	}
	first := opened.fake.Sent[sentBefore].Signatures[0].String()
	if atPoll == nil || atPoll.Sealed || atPoll.SettledSignature != nil ||
		atPoll.PendingSettlement == nil || atPoll.PendingSettlement.Signature != first {
		t.Fatalf("at the first poll: %+v", atPoll)
	}
	state, err := store.GetChannel(context.Background(), opened.channelID)
	if err != nil || reference != first || !state.Sealed || *state.SettledSignature != first || state.PendingSettlement != nil {
		t.Fatalf("after close: %q %+v %v, want sealed by %s", reference, state, err, first)
	}
}

// storedSettlement opens a channel, requests its close and stores a pending
// settlement valid through height, or with no height an unsealed settled
// signature as older versions recorded it, returning the close to re-drive.
func storedSettlement(t *testing.T, opened openedSession, stored string, height *uint64) *intents.ClosePayload {
	t.Helper()
	ctx := context.Background()
	final := finalClose(t, opened)
	if _, err := opened.session.core.ProcessClose(ctx, final); err != nil {
		t.Fatal(err)
	}
	if _, err := opened.session.core.store.UpdateChannel(ctx, opened.channelID, func(current *ChannelState) (ChannelState, error) {
		next := current.clone()
		if height == nil {
			next.SettledSignature = &stored
		} else {
			next.PendingSettlement = &PendingSettlement{Signature: stored, LastValidBlockHeight: *height}
		}
		return next, nil
	}); err != nil {
		t.Fatal(err)
	}
	return final
}

// setChannelStatus makes the fake cluster hold opened's channel account at
// status.
func setChannelStatus(t *testing.T, opened openedSession, status pcgen.ChannelStatus) {
	t.Helper()
	opened.fake.Accounts[opened.channelID] = confirmedChannel(t, opened.params, sessionDistributionHash(nil),
		func(channel *pcgen.Channel, account *rpc.Account) {
			channel.Status, account.Owner = uint8(status), paymentchannels.ProgramPubkey()
		})
}

// preflightRefusal is the send error of a transaction the node refused to
// simulate.
var preflightRefusal = &jsonrpc.RPCError{Code: -32002, Message: "Transaction simulation failed"}

func TestACloseRetryReconcilesTheStoredSettlement(t *testing.T) {
	ctx := context.Background()
	// The cluster's latest blockhash is valid through 1000, so its block
	// height is 850.
	live, expired := uint64(900), uint64(800)
	failed := &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed, Err: "InstructionError"}
	cases := map[string]struct {
		status           *rpc.SignatureStatusesResult
		height           *uint64
		onChain          pcgen.ChannelStatus
		finalizedMissing bool
		refused          bool
		outcome          string
	}{
		"landed, confirmed":                       {status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed}, height: &live, outcome: "sealed"},
		"landed, finalized":                       {status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusFinalized}, height: &live, outcome: "sealed"},
		"unseen, live":                            {height: &live, outcome: "in progress"},
		"processed, live":                         {status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusProcessed}, height: &live, outcome: "in progress"},
		"failed at processed":                     {status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusProcessed, Err: "InstructionError"}, height: &live, outcome: "in progress"},
		"failed on-chain":                         {status: failed, height: &live, outcome: "resettled"},
		"failed, channel distributed":             {status: failed, height: &live, onChain: pcgen.ChannelStatus_Distributed, outcome: "sealed on-chain"},
		"failed, channel sealed, not distributed": {status: failed, height: &live, onChain: pcgen.ChannelStatus_Sealed, refused: true, outcome: "unsealed"},
		"failed, channel missing at finalized":    {status: failed, height: &live, finalizedMissing: true, refused: true, outcome: "unsealed"},
		"unseen, expired":                         {height: &expired, outcome: "resettled"},
		"unseen, expired, channel distributed":    {height: &expired, onChain: pcgen.ChannelStatus_Distributed, outcome: "sealed on-chain"},
		"older record, landed":                    {status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed}, outcome: "sealed"},
		"older record, unseen":                    {outcome: "resettled"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			opened := newOpenedSession(t)
			store := opened.session.core.store
			opened.session.rpc = &settlementRPC{FakeRPC: opened.fake, height: 1000, finalizedMissing: tc.finalizedMissing, refuse: tc.refused}
			stored := solana.Signature{7}.String()
			final := storedSettlement(t, opened, stored, tc.height)
			opened.fake.Statuses[stored] = tc.status
			if tc.onChain != pcgen.ChannelStatus_Open {
				setChannelStatus(t, opened, tc.onChain)
			}
			sentBefore := len(opened.fake.Sent)
			reference, err := opened.session.handleClose(ctx, final)
			sent := len(opened.fake.Sent) - sentBefore
			state, _ := store.GetChannel(ctx, opened.channelID)
			switch tc.outcome {
			case "sealed":
				if err != nil || sent != 0 || reference != stored || !state.Sealed || *state.SettledSignature != stored ||
					state.PendingSettlement != nil {
					t.Errorf("%q %v, sent %d, %+v", reference, err, sent, state)
				}
			case "in progress":
				if !hasCode(err, core.ErrCodeSettlementInProgress) || sent != 0 || state.Sealed || state.SettledSignature != nil ||
					!reflect.DeepEqual(state.PendingSettlement, &PendingSettlement{Signature: stored, LastValidBlockHeight: *tc.height}) {
					t.Errorf("%v, sent %d, %+v", err, sent, state)
				}
			case "sealed on-chain":
				if err != nil || sent != 0 || !state.Sealed || state.SettledSignature != nil || state.PendingSettlement != nil {
					t.Errorf("%v, sent %d, %+v", err, sent, state)
				}
			case "unsealed":
				if !hasCode(err, core.ErrCodeRPC) || sent != 0 || state.Sealed || state.SettledSignature != nil ||
					state.PendingSettlement != nil {
					t.Errorf("%v, sent %d, %+v", err, sent, state)
				}
			case "resettled":
				if err != nil || sent != 1 {
					t.Fatalf("%v, sent %d", err, sent)
				}
				resettled := opened.fake.Sent[sentBefore].Signatures[0].String()
				if reference != resettled || !state.Sealed || *state.SettledSignature != resettled {
					t.Errorf("%q %+v, want sealed by %s", reference, state, resettled)
				}
			}
		})
	}
}

// A retry that finds its failed settlement already replaced by another
// close's sealed one keeps that record and sends nothing.
func TestACloseRetryClearsOnlyTheSettlementItReconciled(t *testing.T) {
	ctx := context.Background()
	opened := newOpenedSession(t)
	store := opened.session.core.store
	failed, other := solana.Signature{7}.String(), solana.Signature{8}.String()
	final := storedSettlement(t, opened, failed, nil)
	opened.session.rpc = &settlementRPC{FakeRPC: opened.fake, polled: func() *rpc.SignatureStatusesResult {
		if _, err := store.UpdateChannel(ctx, opened.channelID, func(current *ChannelState) (ChannelState, error) {
			next := current.clone()
			next.Sealed, next.SettledSignature = true, &other
			return next, nil
		}); err != nil {
			t.Error(err)
		}
		return &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed, Err: "InstructionError"}
	}}
	sentBefore := len(opened.fake.Sent)
	reference, err := opened.session.handleClose(ctx, final)
	state, _ := store.GetChannel(ctx, opened.channelID)
	if err != nil || reference != other || len(opened.fake.Sent) != sentBefore || !state.Sealed || *state.SettledSignature != other {
		t.Fatalf("%q %v, sent %d, %+v, want sealed by %s", reference, err, len(opened.fake.Sent)-sentBefore, state, other)
	}
}

// Once the recorded final voucher no longer outlasts the settlement window, a
// retried close still seals on its pending settlement but sends no new one
// once that voucher has expired, and a replay whose voucher data changed is
// refused.
func TestALateCloseRetryReconcilesPastTheVoucherWindow(t *testing.T) {
	ctx := context.Background()
	live, expired := uint64(900), uint64(800)
	window := intents.DefaultSessionExpiresAt
	cases := map[string]struct {
		height         *uint64
		status         *rpc.SignatureStatusesResult
		expiredVoucher bool
		tamper         bool
		want           string
	}{
		"settlement landed":    {height: &live, status: &rpc.SignatureStatusesResult{ConfirmationStatus: rpc.ConfirmationStatusConfirmed}},
		"settlement expired":   {height: &expired, expiredVoucher: true, want: "voucher has expired"},
		"changed voucher data": {height: &live, tamper: true, want: "signature verification failed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			opened := newOpenedSession(t)
			opened.session.rpc = &settlementRPC{FakeRPC: opened.fake, height: 1000}
			stored := solana.Signature{7}.String()
			final := storedSettlement(t, opened, stored, tc.height)
			opened.fake.Statuses[stored] = tc.status
			opened.session.core.config.SettlementWindowSeconds = &window
			if tc.expiredVoucher {
				past := time.Now().Unix() - 1
				if _, err := opened.session.core.store.UpdateChannel(ctx, opened.channelID, func(current *ChannelState) (ChannelState, error) {
					next := current.clone()
					next.HighestVoucherExpiresAt = &past
					return next, nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.tamper {
				voucher := *final.Voucher
				earlier := *voucher.Data.ExpiresAt - 1
				voucher.Data.ExpiresAt = &earlier
				final = &intents.ClosePayload{ChannelID: final.ChannelID, Voucher: &voucher}
			}
			sentBefore := len(opened.fake.Sent)
			reference, err := opened.session.handleClose(ctx, final)
			state, _ := opened.session.core.store.GetChannel(ctx, opened.channelID)
			if sent := len(opened.fake.Sent) - sentBefore; sent != 0 {
				t.Fatalf("sent %d settlements, want none", sent)
			}
			if tc.want != "" {
				requireRejected(t, name, err, tc.want)
				if state.Sealed {
					t.Errorf("sealed: %+v", state)
				}
				return
			}
			if err != nil || reference != stored || !state.Sealed || *state.SettledSignature != stored {
				t.Errorf("%q %v %+v, want sealed by %s", reference, err, state, stored)
			}
		})
	}
	opened := newOpenedSession(t)
	final := finalClose(t, opened)
	if _, err := opened.session.core.ProcessClose(ctx, final); err != nil {
		t.Fatal(err)
	}
	opened.session.core.config.SettlementWindowSeconds = &window
	_, err := opened.session.core.ProcessClose(ctx, final)
	requireRejected(t, "no pending settlement", err, "settlement window")
}

// A settlement the node refused at preflight never went out, so the close
// is retryable at once.
func TestARefusedSettlementStaysRetryable(t *testing.T) {
	ctx := context.Background()
	opened := newOpenedSession(t)
	store := opened.session.core.store
	opened.session.rpc = &settlementRPC{FakeRPC: opened.fake, polled: func() *rpc.SignatureStatusesResult { return nil }}
	opened.fake.SendErr = preflightRefusal
	final := finalClose(t, opened)
	if _, err := opened.session.handleClose(ctx, final); !hasCode(err, core.ErrCodeRPC) {
		t.Fatalf("refused send: %v", err)
	}
	if state, _ := store.GetChannel(ctx, opened.channelID); state.SettledSignature != nil || state.PendingSettlement != nil {
		t.Fatalf("a refused settlement stayed stored: %+v", state)
	}
	sentBefore := len(opened.fake.Sent)
	opened.fake.SendErr = nil
	reference, err := opened.session.handleClose(ctx, final)
	if err != nil || len(opened.fake.Sent) != sentBefore+1 {
		t.Fatalf("retry: %v, sent %d, want 1", err, len(opened.fake.Sent)-sentBefore)
	}
	resettled := opened.fake.Sent[sentBefore].Signatures[0].String()
	state, _ := store.GetChannel(ctx, opened.channelID)
	if reference != resettled || !state.Sealed || *state.SettledSignature != resettled {
		t.Fatalf("retry: %q %+v, want sealed by %s", reference, state, resettled)
	}
}

// A settlement refused at preflight seals the channel locally only when its
// account, read at finalized, is distributed, and the close then succeeds;
// otherwise the close fails and the next close sends again.
func TestARefusedSettlementFollowsTheChannelAccount(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		onChain          pcgen.ChannelStatus
		finalizedMissing bool
		sealed           bool
	}{
		"distributed":                            {onChain: pcgen.ChannelStatus_Distributed, sealed: true},
		"sealed, not distributed":                {onChain: pcgen.ChannelStatus_Sealed},
		"present at confirmed, missing at final": {finalizedMissing: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			opened := newOpenedSession(t)
			store := opened.session.core.store
			opened.session.rpc = &settlementRPC{FakeRPC: opened.fake, finalizedMissing: tc.finalizedMissing,
				polled: func() *rpc.SignatureStatusesResult { return nil }}
			opened.fake.SendErr = preflightRefusal
			if tc.onChain != pcgen.ChannelStatus_Open {
				setChannelStatus(t, opened, tc.onChain)
			}
			final := finalClose(t, opened)
			sentBefore := len(opened.fake.Sent)
			_, err := opened.session.handleClose(ctx, final)
			state, _ := store.GetChannel(ctx, opened.channelID)
			if (err == nil) != tc.sealed || (!tc.sealed && !hasCode(err, core.ErrCodeRPC)) ||
				len(opened.fake.Sent) != sentBefore || state.Sealed != tc.sealed ||
				state.SettledSignature != nil || state.PendingSettlement != nil {
				t.Fatalf("%v, sent %d, %+v", err, len(opened.fake.Sent)-sentBefore, state)
			}
			if tc.sealed {
				return
			}
			opened.fake.SendErr = nil
			reference, err := opened.session.handleClose(ctx, final)
			if err != nil || len(opened.fake.Sent) != sentBefore+1 {
				t.Fatalf("retry: %v, sent %d, want 1", err, len(opened.fake.Sent)-sentBefore)
			}
			resettled := opened.fake.Sent[sentBefore].Signatures[0].String()
			state, _ = store.GetChannel(ctx, opened.channelID)
			if reference != resettled || !state.Sealed || *state.SettledSignature != resettled {
				t.Errorf("retry: %q %+v, want sealed by %s", reference, state, resettled)
			}
		})
	}
}

// racingRPC holds the first two blockhash reads until both concurrent closes
// have read the unsettled channel, and gives each read its own blockhash.
type racingRPC struct {
	*settlementRPC
	arrived sync.WaitGroup
	next    atomic.Uint32
}

func (r *racingRPC) GetLatestBlockhash(ctx context.Context, commitment rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error) {
	read := r.next.Add(1)
	if read <= 2 {
		r.arrived.Done()
		r.arrived.Wait()
	}
	out, err := r.FakeRPC.GetLatestBlockhash(ctx, commitment)
	if err != nil {
		return nil, err
	}
	out.Value.Blockhash = solana.Hash{byte(read)}
	return out, nil
}

func TestConcurrentClosesSendOneSettlement(t *testing.T) {
	ctx := context.Background()
	opened := newOpenedSession(t)
	if _, err := opened.session.core.ProcessClose(ctx, finalClose(t, opened)); err != nil {
		t.Fatal(err)
	}
	cluster := &racingRPC{settlementRPC: &settlementRPC{FakeRPC: opened.fake}}
	cluster.arrived.Add(2)
	opened.session.rpc = cluster
	sentBefore := len(opened.fake.Sent)
	var closes sync.WaitGroup
	references, errs := make([]string, 2), make([]error, 2)
	for i := range references {
		closes.Add(1)
		go func() {
			defer closes.Done()
			references[i], errs[i] = opened.session.closeAndSettleChannel(ctx, opened.channelID)
		}()
	}
	closes.Wait()
	if len(opened.fake.Sent) != sentBefore+1 {
		t.Fatalf("concurrent closes sent %d settlements, want 1", len(opened.fake.Sent)-sentBefore)
	}
	landed := opened.fake.Sent[sentBefore].Signatures[0].String()
	state, _ := opened.session.core.store.GetChannel(ctx, opened.channelID)
	if !state.Sealed || *state.SettledSignature != landed {
		t.Fatalf("%+v, want sealed by %s", state, landed)
	}
	returnedLanded := false
	for i, err := range errs {
		switch {
		case err == nil && references[i] == landed:
			returnedLanded = true
		case !hasCode(err, core.ErrCodeSettlementInProgress):
			t.Errorf("close %d: %q %v", i, references[i], err)
		}
	}
	if !returnedLanded {
		t.Errorf("no close returned the landed settlement %s: %q %v", landed, references, errs)
	}
}

func TestCloseOnIdleWithoutASignerOnlyFlagsTheClose(t *testing.T) {
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	session := &Session{core: fx.server()}
	session.closeOnIdle(state.ChannelID)
	stored, err := fx.store.GetChannel(context.Background(), state.ChannelID)
	if err != nil || stored.CloseRequestedAt == nil || stored.Sealed {
		t.Fatalf("without a signer the close is only requested: %+v %v", stored, err)
	}
}

func TestSessionLifecycleArmsOnlyWithACloseDelay(t *testing.T) {
	session := newTestSession(t, func(o *SessionOptions) { o.CloseDelay = time.Hour })
	if session.lifecycle == nil {
		t.Fatal("a positive close delay did not arm the watchdog")
	}
	session.touch("channel")
	session.Shutdown()
	if newTestSession(t, nil).lifecycle != nil {
		t.Fatal("the watchdog is armed without a close delay")
	}
}
