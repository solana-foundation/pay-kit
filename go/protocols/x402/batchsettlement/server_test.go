package batchsettlement

import (
	"context"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

// A deposit the client builds is accepted, reserved, committed (the open is
// co-signed and broadcast) and the next voucher steps from the committed
// watermark; replaying the deposit after the commit is answered from the
// stored response without serving again.
func TestDepositThenVoucherLifecycle(t *testing.T) {
	w := newWorld(t, nil)
	ctx := context.Background()
	requirements := w.requirements()
	terms := w.terms(requirements)
	channel, payload, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	header := w.header(requirements, payload)
	access, err := w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil {
		t.Fatal(err)
	}
	if access.Kind != AccessServe || !access.Outcome.OpensChannel {
		t.Fatalf("access %+v", access)
	}
	if _, err := w.server.VerifyPayment(ctx, header, "0.001"); codeOf(t, err) != CodeDuplicateSettlement {
		t.Fatalf("a second request on the in-flight channel: %v", err)
	}
	w.rpc.onSend = func([]byte) { w.openOnChain(channel, 5000) }
	if err := w.server.MarkHandlerSucceeded(ctx, access.Outcome); err != nil {
		t.Fatal(err)
	}
	response, err := w.server.FinishCommit(ctx, access.Outcome)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.rpc.sent) != 1 || response.Transaction == "" || *response.Extra.ChargedAmount != "1000" {
		t.Fatalf("commit response %+v, sent %d", response, len(w.rpc.sent))
	}
	if err := channel.ApplyPaymentResponse(response, requirements, *payload.Voucher); err != nil {
		t.Fatal(err)
	}
	replay, err := w.server.VerifyAndReservePayment(ctx, header, "0.001")
	if err != nil || replay.Kind != AccessReplay || replay.Response.Transaction != response.Transaction {
		t.Fatalf("replayed deposit: %+v %v", replay, err)
	}
	next, err := channel.VoucherPayload(w.payer, terms.Amount)
	if err != nil {
		t.Fatal(err)
	}
	served, err := w.server.VerifyAndReservePayment(ctx, w.header(requirements, next), "0.001")
	if err != nil || served.Kind != AccessServe || served.Outcome.MaxClaimable != 2000 {
		t.Fatalf("next voucher: %+v %v", served, err)
	}
	if err := w.server.ReleaseAuthorization(ctx, served.Outcome); err != nil {
		t.Fatal(err)
	}
}

// Every voucher must step the watermark by exactly the price.
func TestVoucherWatermark(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	channel, _, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	binding := w.server.Binding()
	slot := channel.Config.OpenSlot
	for _, tc := range []struct {
		charged, deposit uint64
		want             Code
	}{
		{3000, 5000, ""}, {2000, 5000, CodeCumulativeAmountMismatch}, {3500, 5000, CodeCumulativeAmountMismatch},
		{3000, 3500, CodeCumulativeExceedsDeposit},
	} {
		if err := w.store.Put(context.Background(), &ChannelRecord{
			ChannelID: channel.ID.String(), PayerAuthorizer: channel.Config.PayerAuthorizer, Payer: channel.Config.Payer,
			Deposit: tc.deposit, Cumulative: 3000, OpenSlot: &slot, Binding: &binding,
		}); err != nil {
			t.Fatal(err)
		}
		w.openOnChain(channel, tc.deposit)
		channel.Charged = tc.charged
		payload, err := channel.VoucherPayload(w.payer, terms.Amount)
		if err != nil {
			t.Fatal(err)
		}
		access, err := w.server.VerifyAndReservePayment(context.Background(), w.header(requirements, payload), "0.001")
		if tc.want == "" {
			if err != nil || access.Kind != AccessServe {
				t.Fatalf("charged %d: %+v %v", tc.charged, access, err)
			}
			access.Outcome.Release()
			continue
		}
		if got := codeOf(t, err); got != tc.want {
			t.Fatalf("charged %d over deposit %d: got %s, want %s", tc.charged, tc.deposit, got, tc.want)
		}
	}
}

// The sponsor never co-signs a setup transaction that drifts from the
// challenge: a foreign memo, an unadvertised version, an over-cap budget.
func TestSetupTransactionPolicy(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	terms.Memo = "not-the-invoice"
	_, payload, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, payload), "0.001"); codeOf(t, err) != CodeSetupTransaction {
		t.Fatalf("foreign memo: %v", err)
	}
	terms = w.terms(requirements)
	terms.TxVersion = txv1.V1
	_, payload, err = BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, payload), "0.001"); codeOf(t, err) != CodeUnsupportedTxVersion {
		t.Fatalf("version 1 on a version-0 route: %v", err)
	}
	terms.TxVersion = txv1.V0
	_, payload, err = BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot-OpenSlotWindow-200)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, payload), "0.001"); codeOf(t, err) != CodeSetupTransaction {
		t.Fatalf("stale open slot: %v", err)
	}
}

// A version-1 route advertises its redemption capacity and accepts a
// version-1 deposit the client negotiates.
func TestVersionOneRoute(t *testing.T) {
	w := newWorld(t, []txv1.Version{txv1.V0, txv1.V1})
	requirements := w.requirements()
	if requirements.Extra.MaxClaimChannels == nil || *requirements.Extra.MaxClaimChannels != V1MaxClaimChannels {
		t.Fatalf("extra %+v", requirements.Extra)
	}
	terms := w.terms(requirements)
	if terms.TxVersion != txv1.V1 {
		t.Fatalf("negotiated %d", terms.TxVersion)
	}
	_, payload, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	access, err := w.server.VerifyAndReservePayment(context.Background(), w.header(requirements, payload), "0.001")
	if err != nil || access.Kind != AccessServe {
		t.Fatalf("%+v %v", access, err)
	}
	access.Outcome.Release()
}

// paymentPayload.accepted must equal the route on every field it sets.
func TestAcceptedMustMatchRoute(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	terms := w.terms(requirements)
	_, payload, err := BuildDeposit(w.payer, requirements, terms, 5000, solana.Hash{}, w.openSlot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.server.VerifyPayment(context.Background(), w.header(requirements, payload), "0.002"); codeOf(t, err) != CodePaymentRequirements {
		t.Fatalf("price drift: %v", err)
	}
}
