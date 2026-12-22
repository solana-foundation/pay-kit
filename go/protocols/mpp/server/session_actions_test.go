package server

import (
	"context"
	"sync"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/system"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

func voucherPayload(voucher intents.SignedVoucher) *intents.VoucherPayload {
	return &intents.VoucherPayload{ChannelID: voucher.Data.ChannelID, Voucher: voucher}
}

func TestVerifyVoucherAdvancesTheWatermarkOnce(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	server := fx.server()
	voucher := fx.signVoucher(t, state.ChannelID, "100", fx.signer)
	cumulative, err := server.VerifyVoucher(ctx, voucherPayload(voucher), 100)
	if err != nil || cumulative != 100 {
		t.Fatalf("accept: %d %v", cumulative, err)
	}
	_, err = server.VerifyVoucher(ctx, voucherPayload(voucher), 100)
	requireRejected(t, "exact replay", err, "already accepted")
	expiresAt := intents.DefaultSessionExpiresAt
	equal, err := intents.SignVoucher(intents.VoucherData{ChannelID: state.ChannelID, CumulativeAmount: "100", ExpiresAt: &expiresAt}, keySigner{fx.signer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.VerifyVoucher(ctx, voucherPayload(equal), 100)
	requireRejected(t, "equal to accepted", err, "must exceed watermark")
	_, err = server.VerifyVoucher(ctx, voucherPayload(fx.signVoucher(t, state.ChannelID, "150", fx.signer)), 100)
	requireRejected(t, "increment below price", err, "insufficient authorized voucher availability")
	_, err = server.VerifyVoucher(ctx, voucherPayload(fx.signVoucher(t, state.ChannelID, "1001", fx.signer)), 100)
	requireRejected(t, "exceeds deposit", err, "exceeds deposit")
}

func TestVerifyVoucherRefusesSignerAndRoutingDrift(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	server := fx.server()

	stranger := fx.signVoucher(t, state.ChannelID, "100", newKey(t))
	_, err := server.VerifyVoucher(ctx, voucherPayload(stranger), 100)
	requireRejected(t, "wrong signer", err, "signer does not match")

	forged := stranger
	forged.Signer = fx.signer.PublicKey().String()
	_, err = server.VerifyVoucher(ctx, voucherPayload(forged), 100)
	requireRejected(t, "signer claim forged", err, "signature verification failed")

	tampered := fx.signVoucher(t, state.ChannelID, "100", fx.signer)
	tampered.Data.CumulativeAmount = "200"
	_, err = server.VerifyVoucher(ctx, voucherPayload(tampered), 100)
	requireRejected(t, "cumulative tampered", err, "signature verification failed")

	routed := voucherPayload(fx.signVoucher(t, state.ChannelID, "100", fx.signer))
	routed.ChannelID = solana.SystemProgramID.String()
	_, err = server.VerifyVoucher(ctx, routed, 100)
	requireRejected(t, "routing key", err, "action channelId")

	unknown := fx.signVoucher(t, solana.SystemProgramID.String(), "100", fx.signer)
	_, err = server.VerifyVoucher(ctx, voucherPayload(unknown), 100)
	requireRejected(t, "unknown channel", err, "not found")
}

func TestVerifyVoucherRefusesClosingSealedAndOperatorChannels(t *testing.T) {
	ctx := context.Background()
	closing := uint64(1)
	cases := map[string]struct {
		mutate func(*ChannelState)
		want   string
	}{
		"close pending": {func(s *ChannelState) { s.CloseRequestedAt = &closing }, "close is pending"},
		"sealed":        {func(s *ChannelState) { s.Sealed = true }, "already sealed"},
		"operator":      {func(s *ChannelState) { s.VoucherSigner = intents.SessionVoucherSignerOperator }, "authentication"},
	}
	for name, tc := range cases {
		fx := newSessionFixture(t, nil)
		state := fx.seedChannel(t, tc.mutate)
		_, err := fx.server().VerifyVoucher(ctx, voucherPayload(fx.signVoucher(t, state.ChannelID, "100", fx.signer)), 100)
		requireRejected(t, name, err, tc.want)
	}
}

// TestVerifyVoucherIsDoubleSpendSafe races distinct vouchers for the same
// cumulative: exactly one may advance the watermark.
func TestVerifyVoucherIsDoubleSpendSafe(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	server := fx.server()
	const racers = 16
	var accepted sync.WaitGroup
	results := make(chan error, racers)
	for i := 0; i < racers; i++ {
		accepted.Add(1)
		go func() {
			defer accepted.Done()
			voucher := fx.signVoucher(t, state.ChannelID, "100", fx.signer)
			_, err := server.VerifyVoucher(ctx, voucherPayload(voucher), 100)
			results <- err
		}()
	}
	accepted.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	stored, _ := fx.store.GetChannel(ctx, state.ChannelID)
	if wins != 1 || stored.Cumulative != 100 || stored.SpentAmount != 100 {
		t.Fatalf("wins=%d state=%+v", wins, stored)
	}
}

func topUpTx(t *testing.T, fx *sessionFixture, channel solana.PublicKey, amount uint64, feePayer solana.PublicKey, extra ...solana.Instruction) string {
	t.Helper()
	instruction, err := paymentchannels.BuildTopUpInstruction(paymentchannels.TopUpParams{
		Payer: fx.payer.PublicKey(), Channel: channel, Mint: fx.openParams(t, 1000).Mint, Amount: amount,
		TokenProgram: solana.TokenProgramID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return encodeTx(t, fx.signedTx(t, feePayer, append([]solana.Instruction{instruction}, extra...), fx.payer))
}

func TestTopUpPreBroadcastBindsTheStoredChannel(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	channel := solana.MustPublicKeyFromBase58(state.ChannelID)
	server := fx.server()
	payload := func(amount string, tx string) *intents.TopUpPayload {
		return &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: amount, Transaction: tx}
	}
	if _, err := server.VerifyTopUpPreBroadcast(ctx, payload("500", topUpTx(t, fx, channel, 500, fx.payer.PublicKey()))); err != nil {
		t.Fatalf("client-paid top-up: %v", err)
	}
	_, err := server.VerifyTopUpPreBroadcast(ctx, payload("400", topUpTx(t, fx, channel, 500, fx.payer.PublicKey())))
	requireRejected(t, "amount", err, "does not match additionalAmount")
	_, err = server.VerifyTopUpPreBroadcast(ctx, payload("0", topUpTx(t, fx, channel, 0, fx.payer.PublicKey())))
	requireRejected(t, "zero", err, "additionalAmount must be positive")
	_, err = server.VerifyTopUpPreBroadcast(ctx, payload("500", topUpTx(t, fx, newKey(t).PublicKey(), 500, fx.payer.PublicKey())))
	requireRejected(t, "other channel", err, "do not match the stored channel")
	drain := system.NewTransferInstruction(1, fx.payer.PublicKey(), newKey(t).PublicKey()).Build()
	_, err = server.VerifyTopUpPreBroadcast(ctx, payload("500", topUpTx(t, fx, channel, 500, fx.payer.PublicKey(), drain)))
	requireRejected(t, "extra instruction", err, "unexpected instruction")
	_, err = server.VerifyTopUpPreBroadcast(ctx, payload("500", topUpTx(t, fx, channel, 500, fx.sponsor.PublicKey())))
	requireRejected(t, "fee payer", err, "fee payer does not match")
	_, err = server.VerifyTopUpPreBroadcast(ctx, payload("5x", topUpTx(t, fx, channel, 500, fx.payer.PublicKey())))
	requireRejected(t, "not decimal", err, "invalid additionalAmount")
}

func TestTopUpCoSignsForTheSponsorAndRefusesClosingChannels(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.sponsored() })
	state := fx.seedChannel(t, nil)
	channel := solana.MustPublicKeyFromBase58(state.ChannelID)
	payload := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "500",
		Transaction: topUpTx(t, fx, channel, 500, fx.sponsor.PublicKey())}
	tx, err := fx.server().VerifyTopUpPreBroadcast(ctx, payload)
	if err != nil || tx.Tx.Signatures[0].IsZero() {
		t.Fatalf("sponsored top-up: %v", err)
	}
	closing := uint64(1)
	fx.seedChannel(t, func(s *ChannelState) { s.CloseRequestedAt = &closing })
	_, err = fx.server().VerifyTopUpPreBroadcast(ctx, payload)
	requireRejected(t, "close pending", err, "close is pending")
}

func TestProcessTopUpCreditsOncePerTransaction(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	calls := 0
	fx.config.VerifyTopUpTx = func(context.Context, *intents.TopUpPayload) error { calls++; return nil }
	server := fx.server()
	payload := &intents.TopUpPayload{ChannelID: state.ChannelID, AdditionalAmount: "500",
		Transaction: topUpTx(t, fx, solana.MustPublicKeyFromBase58(state.ChannelID), 500, fx.payer.PublicKey())}
	for i := 0; i < 2; i++ {
		next, err := server.ProcessTopUp(ctx, payload)
		if err != nil || next.Deposit != 1500 {
			t.Fatalf("top-up %d: %+v %v", i, next, err)
		}
	}
	if calls != 1 {
		t.Fatalf("verified %d times, want 1 (a resubmission must not re-broadcast)", calls)
	}
}

func TestProcessCloseRequiresTheChannelsAuthorization(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, nil)
	state := fx.seedChannel(t, nil)
	server := fx.server()
	_, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID})
	requireRejected(t, "missing voucher", err, "client close requires a final voucher")
	proof, _ := intents.SignSessionAuthentication(fixtureChallengeID, state.ChannelID, keySigner{fx.payer})
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Authentication: &proof})
	requireRejected(t, "client authentication", err, "client close must use a final voucher")
	over := fx.signVoucher(t, state.ChannelID, "1001", fx.signer)
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &over})
	requireRejected(t, "exceeds deposit", err, "final voucher exceeds deposit")
	mismatched := fx.signVoucher(t, newKey(t).PublicKey().String(), "100", fx.signer)
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &mismatched})
	requireRejected(t, "channel mismatch", err, "close voucher channelId")

	final := fx.signVoucher(t, state.ChannelID, "300", fx.signer)
	closed, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final})
	if err != nil || closed.Cumulative != 300 || closed.CloseRequestedAt == nil {
		t.Fatalf("close: %+v %v", closed, err)
	}
	// A retry before settlement must present the recorded final voucher.
	if _, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &final}); err != nil {
		t.Fatalf("re-drive with the recorded voucher: %v", err)
	}
	higher := fx.signVoucher(t, state.ChannelID, "400", fx.signer)
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &higher})
	requireRejected(t, "re-drive with another voucher", err, "close is pending")
}

func TestOperatorCloseRequiresTheBoundProof(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, nil)
	server := fx.server()
	voucher := fx.signVoucher(t, state.ChannelID, "100", fx.operator)
	_, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Voucher: &voucher})
	requireRejected(t, "voucher", err, "operator close must use authentication")
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID})
	requireRejected(t, "missing proof", err, "operator close requires authentication")
	stranger, _ := intents.SignSessionAuthentication(fixtureChallengeID, state.ChannelID, keySigner{newKey(t)})
	_, err = server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Authentication: &stranger})
	requireRejected(t, "wrong proof", err, "does not match the proof bound at open")
	if _, err := server.ProcessClose(ctx, &intents.ClosePayload{ChannelID: state.ChannelID, Authentication: state.Authentication}); err != nil {
		t.Fatalf("operator close: %v", err)
	}
}

func TestOperatorUseChargesOncePerIdempotencyKey(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, nil)
	server := fx.server()
	use := &intents.UsePayload{ChannelID: state.ChannelID, Authentication: *state.Authentication}
	charge, err := server.ProcessUse(ctx, use, fixtureChallengeID, "key-1", fx.config.Amount)
	if err != nil || charge.Cumulative != 100 || charge.Voucher.Signer != fx.operator.PublicKey().String() {
		t.Fatalf("use: %+v %v", charge, err)
	}
	replay, err := server.ProcessUse(ctx, use, fixtureChallengeID, "key-1", fx.config.Amount)
	if err != nil || !replay.Replay || replay.Voucher.Signature != charge.Voucher.Signature {
		t.Fatalf("replay: %+v %v", replay, err)
	}
	_, err = server.ProcessUse(ctx, use, "challenge-2", "key-1", fx.config.Amount)
	requireRejected(t, "key reused for another challenge", err, "used for a different request")

	authenticated, err := server.AuthenticateUse(ctx, use, fixtureChallengeID, "key-2")
	if err != nil {
		t.Fatal(err)
	}
	_, err = server.ChargeOperatorRequest(ctx, authenticated, keySigner{fx.operator}, 0)
	requireRejected(t, "zero", err, "charge amount must be positive")
	_, err = server.ChargeOperatorRequest(ctx, authenticated, keySigner{fx.operator}, 1000)
	requireRejected(t, "over deposit", err, "insufficient channel availability")
	metered, err := server.ChargeOperatorRequest(ctx, authenticated, keySigner{fx.operator}, 900)
	if err != nil || metered.Cumulative != 1000 {
		t.Fatalf("metered full deposit: %+v %v", metered, err)
	}
	stored, _ := fx.store.GetChannel(ctx, state.ChannelID)
	if stored.SpentAmount != 1000 || *stored.HighestVoucherSignature != metered.Voucher.Signature {
		t.Fatalf("persisted %+v", stored)
	}
}

func TestOperatorUseRefusesStrangersAndClientChannels(t *testing.T) {
	ctx := context.Background()
	fx := newSessionFixture(t, func(fx *sessionFixture) { fx.operatorMode() })
	state := fx.seedChannel(t, nil)
	stranger, _ := intents.SignSessionAuthentication(fixtureChallengeID, state.ChannelID, keySigner{newKey(t)})
	_, err := fx.server().ProcessUse(ctx, &intents.UsePayload{ChannelID: state.ChannelID, Authentication: stranger}, fixtureChallengeID, "k", fx.config.Amount)
	requireRejected(t, "stranger proof", err, "does not match the proof bound at open")
	_, err = fx.server().ProcessUse(ctx, &intents.UsePayload{ChannelID: state.ChannelID, Authentication: *state.Authentication}, fixtureChallengeID, "", fx.config.Amount)
	requireRejected(t, "missing key", err, "Idempotency-Key")

	client := newSessionFixture(t, nil)
	clientState := client.seedChannel(t, nil)
	client.config.VoucherSigner, client.config.Operator = intents.SessionVoucherSignerOperator, fx.config.Operator
	client.config.OperatorSigner = fx.config.OperatorSigner
	_, err = client.server().ProcessUse(ctx, &intents.UsePayload{ChannelID: clientState.ChannelID, Authentication: stranger}, fixtureChallengeID, "k", fx.config.Amount)
	requireRejected(t, "client channel", err, "only valid for an operator-signed channel")
}
