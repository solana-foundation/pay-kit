package x402

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
)

const (
	tokenAccountBytes         = 165
	tokenAccountStateOffset   = 108
	tokenAccountInitialized   = 1
	tokenAccountFrozen        = 2
	tokenAccountTypeAccount   = 2
	extensionImmutableOwner   = 7
	extensionHeaderBytes      = 4
	unparsableTokenExtension  = 0xffff
	maxTokenAccountExtensions = 64
)

// ensurePayoutsReady is settlement readiness (scheme_upto_svm.md Phase 3
// step 8): every distribution recipient's token account must already exist
// and be usable before the deposit is escrowed, because settlement never
// creates it and the program forfeits a payout to an unusable account. The
// fee payer's own account is the payee seat settlement creates itself. A
// failed read is a refusal too. Mirrors the Rust X402Upto::ensure_payouts_ready.
func ensurePayoutsReady(ctx context.Context, rpcClient solanatx.RPCClient, prepared *PreparedUptoOpen, feePayer solana.PublicKey) error {
	for _, entry := range prepared.Distribution {
		if entry.Recipient.Equals(feePayer) {
			continue
		}
		ata, _, err := solana.FindAssociatedTokenAddressWithProgram(entry.Recipient, prepared.Mint, prepared.TokenProgram)
		if err != nil {
			return uptoFail(UptoRejectInvalidPayload, "derive payout token account: %v", err)
		}
		info, err := rpcClient.GetAccountInfoWithOpts(ctx, ata, &rpc.GetAccountInfoOpts{
			Commitment: rpc.CommitmentConfirmed, Encoding: solana.EncodingBase64,
		})
		problem := ""
		switch {
		case errors.Is(err, rpc.ErrNotFound) || (err == nil && (info == nil || info.Value == nil)):
			problem = "does not exist"
		case err != nil:
			return uptoFail(UptoRejectUnavailable, "payout token account read failed: %v", err)
		default:
			problem = unusableTokenAccount(info.Value, entry.Recipient, prepared.Mint, prepared.TokenProgram)
		}
		if problem != "" {
			return uptoFail(UptoRejectInvalidPayload,
				"payout token account %s of %s %s; it must be an initialized token account before payments settle to it",
				ata, entry.Recipient, problem)
		}
	}
	return nil
}

// unusableTokenAccount says why a token account cannot receive a payout, or
// "" when it can. Mirrors the Rust unusable_settlement_account.
func unusableTokenAccount(account *rpc.Account, owner, mint, tokenProgram solana.PublicKey) string {
	if !account.Owner.Equals(tokenProgram) {
		return "is not owned by the declared token program"
	}
	data := account.Data.GetBinary()
	if len(data) < tokenAccountBytes {
		return "is not an initialized token account"
	}
	if accountMint := solana.PublicKeyFromBytes(data[0:32]); !accountMint.Equals(mint) {
		return fmt.Sprintf("holds mint %s rather than %s", accountMint, mint)
	}
	if accountOwner := solana.PublicKeyFromBytes(data[32:64]); !accountOwner.Equals(owner) {
		return fmt.Sprintf("is owned by %s rather than %s", accountOwner, owner)
	}
	state := data[tokenAccountStateOffset]
	if state == tokenAccountFrozen {
		return "is frozen"
	}
	if extension, found := unsupportedAccountExtension(data); found {
		return fmt.Sprintf("carries token account extension %d, which this server will not settle through", extension)
	}
	if state != tokenAccountInitialized {
		return fmt.Sprintf("is in account state %d", state)
	}
	return ""
}

// unsupportedAccountExtension returns the first Token-2022 account extension
// other than ImmutableOwner. The walk is bounded by the data length and by
// maxTokenAccountExtensions entries.
func unsupportedAccountExtension(data []byte) (uint16, bool) {
	if len(data) == tokenAccountBytes {
		return 0, false
	}
	if data[tokenAccountBytes] != tokenAccountTypeAccount {
		return uint16(data[tokenAccountBytes]), true
	}
	cursor := tokenAccountBytes + 1
	for entries := 0; cursor < len(data); entries++ {
		if entries >= maxTokenAccountExtensions {
			return unparsableTokenExtension, true
		}
		if allZero(data[cursor:]) {
			return 0, false
		}
		if len(data)-cursor < extensionHeaderBytes {
			return unparsableTokenExtension, true
		}
		extension := binary.LittleEndian.Uint16(data[cursor:])
		length := int(binary.LittleEndian.Uint16(data[cursor+2:]))
		if extension != extensionImmutableOwner {
			return extension, true
		}
		cursor += extensionHeaderBytes + length
		if cursor > len(data) {
			return unparsableTokenExtension, true
		}
	}
	return 0, false
}

func allZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}
