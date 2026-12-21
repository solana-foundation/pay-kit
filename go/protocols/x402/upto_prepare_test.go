package x402

// Tests for the deposit-settle preflight (PrepareUptoOpen and
// VerifyUptoOpenPreflight): every case starts from one canonical client
// open that verifies and changes only the field under test, so a refusal
// is for that field's reason (scheme_upto_svm.md Phase 3 and the
// client-supplied openTransaction acceptance policy).

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
)

const (
	preflightNow      = int64(1_800_000_000)
	preflightOpenSlot = uint64(400_000_000)
	preflightSalt     = uint64(4242)
)

type preflightFixture struct {
	payer, feePayer, receiver solana.PrivateKey
	payTo, mint               solana.PublicKey
	route                     UptoRoute
	// build overrides, applied by header()
	recipients []paymentchannels.Distribution
	prefix     []solana.Instruction
	suffix     []solana.Instruction
	version    txv1.Version
	unsigned   bool
	payload    func(map[string]any)
	// openEdit, when set, rewrites the built open instruction.
	openEdit func(solana.Instruction) solana.Instruction
	// accepted, when set, rewrites the echoed accepted requirement.
	accepted func(map[string]any)
}

func newPreflightFixture() *preflightFixture {
	f := &preflightFixture{
		payer: testutil.NewPrivateKey(), feePayer: testutil.NewPrivateKey(), receiver: testutil.NewPrivateKey(),
		payTo: testutil.NewPrivateKey().PublicKey(), mint: testutil.NewPrivateKey().PublicKey(),
	}
	f.route = UptoRoute{
		Network: "devnet", AmountBaseUnits: 1_000_000, Asset: f.mint.String(), TokenProgram: solana.TokenProgramID.String(),
		PayTo: f.payTo.String(), FeePayer: f.feePayer.PublicKey().String(), ReceiverAuthorizer: f.receiver.PublicKey().String(),
		WithdrawDelaySeconds: 900, MaxTimeoutSeconds: 300,
	}
	f.recipients = []paymentchannels.Distribution{{Recipient: f.payTo, Bps: 10_000}}
	memo, _ := solanatx.BuildMemoInstruction("00112233445566778899aabbccddeeff")
	f.suffix = []solana.Instruction{memo}
	return f
}

func (f *preflightFixture) channel(t *testing.T) solana.PublicKey {
	t.Helper()
	channel, _, err := paymentchannels.FindChannelPDA(f.payer.PublicKey(), f.feePayer.PublicKey(), f.mint,
		f.receiver.PublicKey(), preflightSalt, preflightOpenSlot)
	if err != nil {
		t.Fatalf("FindChannelPDA: %v", err)
	}
	return channel
}

func (f *preflightFixture) openWire(t *testing.T) []byte {
	t.Helper()
	open, err := paymentchannels.BuildOpenInstruction(paymentchannels.OpenChannelParams{
		Payer: f.payer.PublicKey(), RentPayer: f.feePayer.PublicKey(), Payee: f.feePayer.PublicKey(), Mint: f.mint,
		AuthorizedSigner: f.receiver.PublicKey(), Salt: preflightSalt, OpenSlot: preflightOpenSlot, Deposit: 1_000_000,
		GracePeriod: 900, Recipients: f.recipients, TokenProgram: solana.TokenProgramID,
	})
	if err != nil {
		t.Fatalf("BuildOpenInstruction: %v", err)
	}
	if f.openEdit != nil {
		open = f.openEdit(open)
	}
	instructions := append(append(append([]solana.Instruction{}, f.prefix...), open), f.suffix...)
	blockhash := solana.MustHashFromBase58("11111111111111111111111111111111")
	if f.version == txv1.V1 {
		if f.unsigned {
			t.Fatal("the version-1 fixture always carries the payer signature")
		}
		tx, err := txv1.BuildPartiallySigned(txv1.V1, f.feePayer.PublicKey(), instructions, blockhash,
			txv1.V1ConfigFor(200_000, 0), payerSigner{f.payer})
		if err != nil {
			t.Fatalf("BuildPartiallySigned: %v", err)
		}
		return tx.Bytes()
	}
	tx, err := solanatx.NewV0Transaction(instructions, blockhash, solana.TransactionPayer(f.feePayer.PublicKey()))
	if err != nil {
		t.Fatalf("NewV0Transaction: %v", err)
	}
	tx.Signatures = make([]solana.Signature, tx.Message.Header.NumRequiredSignatures)
	if !f.unsigned {
		if err := solanatx.SignTransaction(tx, payerSigner{f.payer}); err != nil {
			t.Fatalf("SignTransaction: %v", err)
		}
	}
	wire, err := tx.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return wire
}

func (f *preflightFixture) header(t *testing.T) string {
	t.Helper()
	requirements, err := f.route.Requirements()
	if err != nil {
		t.Fatalf("Requirements: %v", err)
	}
	payload := map[string]any{
		"from": f.payer.PublicKey().String(), "maxAmount": "1000000", "expiresAt": preflightNow + 300,
		"validAfter": 0, "nonce": "4242", "channelId": f.channel(t).String(), "deposit": "1000000",
		"authorizedSigner": f.receiver.PublicKey().String(), "openSlot": "400000000",
		"openTransaction": base64.StdEncoding.EncodeToString(f.openWire(t)),
	}
	if f.payload != nil {
		f.payload(payload)
	}
	var accepted any = requirements
	if f.accepted != nil {
		encoded, err := json.Marshal(requirements)
		if err != nil {
			t.Fatalf("marshal requirements: %v", err)
		}
		var edited map[string]any
		if err := json.Unmarshal(encoded, &edited); err != nil {
			t.Fatalf("decode requirements: %v", err)
		}
		f.accepted(edited)
		accepted = edited
	}
	raw, err := json.Marshal(map[string]any{"x402Version": 2, "accepted": accepted, "payload": payload})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func (f *preflightFixture) verify(t *testing.T, rpcClient solanatx.RPCClient) error {
	t.Helper()
	return f.verifyAt(t, rpcClient, preflightOpenSlot)
}

// verifyAt verifies with the challenged recentSlot at slot.
func (f *preflightFixture) verifyAt(t *testing.T, rpcClient solanatx.RPCClient, slot uint64) error {
	t.Helper()
	requirements, err := f.route.Requirements()
	if err != nil {
		t.Fatalf("Requirements: %v", err)
	}
	_, err = VerifyUptoOpenPreflight(context.Background(), rpcClient, f.header(t), []UptoRequirements{requirements},
		signerSigner{f.feePayer}, UptoOpenPolicy{
			ReceiverAuthorizer: f.receiver.PublicKey(), AcceptedVersions: f.route.AcceptedVersions(),
			MaxChannelLifetimeSeconds: DefaultMaxChannelLifetimeSeconds, NowSeconds: preflightNow, RecentSlot: &slot,
		})
	return err
}

func expectReason(t *testing.T, err error, want UptoRejectReason) {
	t.Helper()
	if got := UptoReasonOf(err); got != want {
		t.Fatalf("reason = %d (%v), want %d", got, err, want)
	}
}

func TestUptoPreflightAcceptsCanonicalOpen(t *testing.T) {
	f := newPreflightFixture()
	if err := f.verify(t, testutil.NewFakeRPC()); err != nil {
		t.Fatalf("canonical open must verify: %v", err)
	}
}

// The previous verifier never read the open's recipients, so a client could
// commit any split; the open must carry exactly [{ payTo, 10000 }].
func TestUptoPreflightBindsTheDistribution(t *testing.T) {
	f := newPreflightFixture()
	f.recipients = []paymentchannels.Distribution{{Recipient: f.payTo, Bps: 9_000}, {Recipient: f.payer.PublicKey(), Bps: 1_000}}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectOpenBindingMismatch)
}

func TestUptoPreflightAdmitsBudgetPrefixAndMemoSuffix(t *testing.T) {
	f := newPreflightFixture()
	limit, _ := solanatx.BuildComputeUnitLimit(400_000)
	price, _ := solanatx.BuildComputeUnitPrice(5_000)
	f.prefix = []solana.Instruction{limit, price}
	if err := f.verify(t, testutil.NewFakeRPC()); err != nil {
		t.Fatalf("limit then price at the caps must verify: %v", err)
	}
	f.prefix = []solana.Instruction{price, limit}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectUnexpectedInstruction)
	over, _ := solanatx.BuildComputeUnitPrice(5_000_001)
	f.prefix = []solana.Instruction{over}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectComputePriceOverCap)
}

func TestUptoPreflightBoundsTheSuffix(t *testing.T) {
	f := newPreflightFixture()
	memo, _ := solanatx.BuildMemoInstruction("x")
	f.suffix = []solana.Instruction{memo, memo, memo, memo, memo}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectUnexpectedInstruction)

	f = newPreflightFixture()
	feePayerMemo := solana.NewInstruction(memoProgramKey,
		solana.AccountMetaSlice{solana.Meta(f.feePayer.PublicKey())}, []byte("x"))
	f.suffix = []solana.Instruction{feePayerMemo}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectFeePayerNotAuthority)
}

func TestUptoPreflightRequiresTheDeclaredMemoOnce(t *testing.T) {
	f := newPreflightFixture()
	f.route.Memo = UptoRouteMemo("GET /reports")
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
	memo, _ := solanatx.BuildMemoInstruction(f.route.Memo)
	f.suffix = []solana.Instruction{memo}
	if err := f.verify(t, testutil.NewFakeRPC()); err != nil {
		t.Fatalf("the declared memo must verify: %v", err)
	}
	f.suffix = []solana.Instruction{memo, memo}
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
}

func TestUptoPreflightRequiresThePayerSignature(t *testing.T) {
	f := newPreflightFixture()
	f.unsigned = true
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
}

func TestUptoPreflightRefusesServerOwnedPayloadFields(t *testing.T) {
	f := newPreflightFixture()
	f.payload = func(p map[string]any) { p["voucherSignature"] = "" }
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectUnexpectedVoucher)
	f.payload = func(p map[string]any) { p["type"] = "deposit" }
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectUnexpectedType)
	f.payload = func(p map[string]any) { p["expiresAt"] = 1800000100.5 }
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectInvalidPayload)
}

func TestUptoPreflightBoundsTheLifetime(t *testing.T) {
	f := newPreflightFixture()
	f.payload = func(p map[string]any) { p["expiresAt"] = preflightNow + 300 + 3600 }
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectChannelLifetimeExceeded)
	f.payload = func(p map[string]any) { p["expiresAt"] = preflightNow + 1200 }
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectExpiresAtMismatch)
}

func TestUptoPreflightGatesVersionOne(t *testing.T) {
	f := newPreflightFixture()
	f.version = txv1.V1
	expectReason(t, f.verify(t, testutil.NewFakeRPC()), UptoRejectUnsupportedVersion)
	f.route.TransactionVersions = []txv1.Version{txv1.V0, txv1.V1}
	if err := f.verify(t, testutil.NewFakeRPC()); err != nil {
		t.Fatalf("a version-1 open must verify where version 1 is accepted: %v", err)
	}
}

func TestUptoPreflightRefusesAnOpenChannel(t *testing.T) {
	f := newPreflightFixture()
	rpcClient := testutil.NewFakeRPC()
	rpcClient.MintOwners[f.channel(t).String()] = paymentchannels.ProgramPubkey()
	expectReason(t, f.verify(t, rpcClient), UptoRejectChannelAlreadyOpen)
}

func TestUptoPreflightRefusesTruncatedOpenArgs(t *testing.T) {
	data := make([]byte, 1+openArgsFixedBytes)
	binary.LittleEndian.PutUint32(data[1+28:], 1) // one recipient, no bytes for it
	if _, err := decodeOpenArgs(data); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("error = %v, want malformed open args", err)
	}
}
