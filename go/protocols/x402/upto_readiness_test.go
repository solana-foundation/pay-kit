package x402

import (
	"context"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
)

// Settlement never creates a recipient's token account, so the open is
// refused until every non-fee-payer recipient's account exists and is usable
// (scheme_upto_svm.md Phase 3 step 8).
func TestEnsurePayoutsReadyRequiresTheRecipientAccount(t *testing.T) {
	feePayer := testutil.NewPrivateKey().PublicKey()
	recipient := testutil.NewPrivateKey().PublicKey()
	prepared := &PreparedUptoOpen{
		Mint: testutil.NewPrivateKey().PublicKey(), TokenProgram: solana.TokenProgramID,
		Distribution: []paymentchannels.Distribution{{Recipient: recipient, Bps: 10_000}},
	}
	err := ensurePayoutsReady(context.Background(), testutil.NewFakeRPC(), prepared, feePayer)
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("error = %v, want a missing payout account refusal", err)
	}
	// The fee payer's own account is the payee seat settlement creates.
	if err := ensurePayoutsReady(context.Background(), testutil.NewFakeRPC(), prepared, recipient); err != nil {
		t.Fatalf("fee-payer recipient: %v", err)
	}
}

func TestUnusableTokenAccount(t *testing.T) {
	owner := testutil.NewPrivateKey().PublicKey()
	mint := testutil.NewPrivateKey().PublicKey()
	data := make([]byte, tokenAccountBytes)
	copy(data[0:32], mint[:])
	copy(data[32:64], owner[:])
	data[tokenAccountStateOffset] = tokenAccountInitialized
	account := &rpc.Account{Owner: solana.TokenProgramID, Data: rpc.DataBytesOrJSONFromBytes(data)}
	if problem := unusableTokenAccount(account, owner, mint, solana.TokenProgramID); problem != "" {
		t.Fatalf("usable account refused: %s", problem)
	}
	data[tokenAccountStateOffset] = tokenAccountFrozen
	account.Data = rpc.DataBytesOrJSONFromBytes(data)
	if problem := unusableTokenAccount(account, owner, mint, solana.TokenProgramID); problem != "is frozen" {
		t.Fatalf("problem = %q, want frozen", problem)
	}
	if problem := unusableTokenAccount(account, owner, mint, solana.Token2022ProgramID); !strings.Contains(problem, "token program") {
		t.Fatalf("problem = %q, want wrong token program", problem)
	}
}
