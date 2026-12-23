package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// BuildOptions customize client-side transaction creation.
type BuildOptions struct {
	Broadcast        bool
	ComputeUnitLimit uint32
	ComputeUnitPrice uint64
	ExternalID       string
	// There is deliberately no option to create the top-level recipient's
	// ATA: draft-solana-charge-00 says clients "MUST NOT include ATA
	// creation instructions for the top-level recipient or any other
	// owner". Only splits flagged ataCreationRequired get one.

	// MaxAmountBaseUnits, when non-zero, refuses to sign a challenge whose
	// amount exceeds this cap (in token base units). Opt-in guard for
	// auto-pay integrations where the server controls what gets signed
	// against the user's wallet (#10). Zero means no cap.
	MaxAmountBaseUnits uint64

	// ExpectedNetwork, when non-empty, refuses to sign a challenge whose
	// methodDetails.network does not match (compared canonically, so
	// "mainnet"/"mainnet-beta" are equivalent). Opt-in network pin (#10).
	ExpectedNetwork string

	// AllowUnknownToken2022, when true, permits signing transfers for a
	// Token-2022 mint that is not a known stablecoin. Such mints can carry
	// transfer hooks that execute arbitrary code on every transfer, so they
	// are refused by default (#26). Vanilla Token-program mints are always
	// allowed regardless of this flag.
	AllowUnknownToken2022 bool

	// MaxTransactionVersion is the highest message version the signer can
	// sign; nil means every version the SDK builds. The build picks the
	// highest advertised version at or below it.
	MaxTransactionVersion *paycore.TxVersion
}

// BuildChargeTransaction creates a payment credential payload from challenge
// fields. It builds the highest message version the challenge advertises in
// methodDetails.transactionVersions ([0] when absent) that the signer can
// sign (options.MaxTransactionVersion), and refuses a build over that
// version's wire limits rather than hand the server a transaction it must
// reject (mpp-specs-txv1: "Clients MUST build one of the advertised
// versions").
func BuildChargeTransaction(
	ctx context.Context,
	signer solanatx.Signer,
	rpcClient solanatx.RPCClient,
	amount string,
	currency string,
	recipient string,
	methodDetails paycore.MethodDetails,
	options BuildOptions,
) (paycore.CredentialPayload, error) {
	if err := validateChallengeDetails(currency, methodDetails); err != nil {
		return paycore.CredentialPayload{}, err
	}
	version, err := txv1.NegotiateAdvertised(methodDetails.TransactionVersions, options.MaxTransactionVersion)
	if err != nil {
		return paycore.CredentialPayload{}, err
	}
	total, err := parseAmount(amount)
	if err != nil {
		return paycore.CredentialPayload{}, err
	}
	primaryAmount, err := solanatx.SplitAmounts(total, methodDetails.Splits)
	if err != nil {
		return paycore.CredentialPayload{}, err
	}
	if options.ComputeUnitLimit == 0 {
		options.ComputeUnitLimit = 200_000
	}
	if options.ComputeUnitPrice == 0 {
		options.ComputeUnitPrice = 1
	}
	recipientKey, err := solana.PublicKeyFromBase58(recipient)
	if err != nil {
		return paycore.CredentialPayload{}, core.WrapError(core.ErrCodeInvalidConfig, "invalid recipient", err)
	}
	useServerFeePayer := methodDetails.FeePayer != nil && *methodDetails.FeePayer && !options.Broadcast
	if options.Broadcast && methodDetails.FeePayer != nil && *methodDetails.FeePayer {
		return paycore.CredentialPayload{}, core.NewError(core.ErrCodeInvalidConfig, `type="signature" cannot be used with fee sponsorship`)
	}
	// The payer of fees and of any split ATA rent: the server sponsor when
	// the challenge names one, else the signer.
	payer := signer.PublicKey()
	if useServerFeePayer {
		if payer, err = serverFeePayer(methodDetails.FeePayerKey, signer.PublicKey()); err != nil {
			return paycore.CredentialPayload{}, err
		}
	}
	legs := chargeLegs{primary: recipientKey, primaryAmount: primaryAmount, payer: payer}
	var body []solana.Instruction
	if isNativeSOL(currency) {
		body, err = solChargeInstructions(signer.PublicKey(), legs, methodDetails, options)
	} else {
		body, err = splChargeInstructions(ctx, signer.PublicKey(), rpcClient, currency, legs, methodDetails, options)
	}
	if err != nil {
		return paycore.CredentialPayload{}, err
	}
	blockhash, err := solanatx.ResolveRecentBlockhash(ctx, rpcClient, methodDetails.RecentBlockhash)
	if err != nil {
		return paycore.CredentialPayload{}, core.WrapError(core.ErrCodeRPC, "fetch recent blockhash", err)
	}
	tx, err := buildVersioned(version, body, blockhash, payer, signer, options)
	if err != nil {
		return paycore.CredentialPayload{}, err
	}
	if options.Broadcast {
		return broadcastCharge(ctx, rpcClient, tx)
	}
	return paycore.CredentialPayload{Type: "transaction", Transaction: base64.StdEncoding.EncodeToString(tx.Bytes())}, nil
}

// buildVersioned signs the charge in the negotiated version: version 0 leads
// with the ComputeBudget instructions (limit, then price), version 1 carries
// the same budget, the priority fee it implies and the maximum loaded-account
// data in its header. A build over the version's wire limits is refused
// rather than handed to a server that must reject it.
func buildVersioned(version txv1.Version, body []solana.Instruction, blockhash solana.Hash,
	payer solana.PublicKey, signer solanatx.Signer, options BuildOptions) (*txv1.Transaction, error) {
	var config txv1.Config
	instructions := body
	if version == txv1.V1 {
		config = txv1.V1ConfigFor(options.ComputeUnitLimit, options.ComputeUnitPrice)
	} else {
		limit, err := solanatx.BuildComputeUnitLimit(options.ComputeUnitLimit)
		if err != nil {
			return nil, err
		}
		price, err := solanatx.BuildComputeUnitPrice(options.ComputeUnitPrice)
		if err != nil {
			return nil, err
		}
		instructions = append([]solana.Instruction{limit, price}, body...)
	}
	tx, err := txv1.BuildPartiallySigned(version, payer, instructions, blockhash, config, signer)
	if err != nil {
		return nil, core.WrapError(core.ErrCodeInvalidPayload, "invalid payload: build transaction", err)
	}
	return tx, nil
}

// broadcastCharge sends a push-mode charge and returns its signature
// credential. solana-go sends legacy and version 0 only, so a push-mode
// version-1 build is refused here rather than sent as something else.
func broadcastCharge(ctx context.Context, rpcClient solanatx.RPCClient, tx *txv1.Transaction) (paycore.CredentialPayload, error) {
	solanaTx, err := tx.Sendable()
	if err != nil {
		return paycore.CredentialPayload{}, core.WrapError(core.ErrCodeInvalidConfig, `type="signature" (push mode)`, err)
	}
	signature, err := solanatx.SendTransaction(ctx, rpcClient, solanaTx)
	if err != nil {
		return paycore.CredentialPayload{}, core.WrapError(core.ErrCodeRPC, "send transaction", err)
	}
	if err := solanatx.WaitForConfirmation(ctx, rpcClient, signature); err != nil {
		return paycore.CredentialPayload{}, core.WrapError(core.ErrCodeTransactionFailed, "confirm transaction", err)
	}
	return paycore.CredentialPayload{Type: "signature", Signature: signature.String()}, nil
}

// supportedChallengeNetworks are the clusters a charge challenge may name
// (draft-solana-charge-00 Method Details: "MUST be one of \"mainnet\",
// \"devnet\", or \"localnet\". Defaults to \"mainnet\" if omitted.");
// "mainnet-beta" is the legacy spelling of mainnet.
var supportedChallengeNetworks = map[paycore.SolanaNetwork]bool{
	"": true, paycore.NetworkMainnet: true, paycore.NetworkDevnet: true, paycore.NetworkLocalnet: true,
}

// validateChallengeDetails refuses, before any RPC work, a challenge the
// method spec rules out: an unknown cluster (which would otherwise resolve
// symbols to a mainnet mint), a tokenProgram on a native SOL charge, a
// sponsored challenge that names no fee payer, and ataCreationRequired on
// anything but an SPL mint-address charge.
func validateChallengeDetails(currency string, details paycore.MethodDetails) error {
	invalid := func(message string) error { return core.NewError(core.ErrCodeInvalidChallenge, message) }
	if !supportedChallengeNetworks[paycore.ParseSolanaNetwork(details.Network)] {
		return invalid(fmt.Sprintf("unsupported challenge network %q (allowed: mainnet, devnet, localnet)", details.Network))
	}
	native := isNativeSOL(currency)
	if native && details.TokenProgram != "" {
		return invalid(`invalid challenge: methodDetails.tokenProgram MUST NOT be present when currency is "sol"`)
	}
	if details.FeePayer != nil && *details.FeePayer && details.FeePayerKey == "" {
		return invalid("invalid challenge: methodDetails.feePayer is true but the challenge requires feePayerKey and names none")
	}
	for _, split := range details.Splits {
		if split.AtaCreationRequired == nil || !*split.AtaCreationRequired {
			continue
		}
		if native {
			return invalid("ataCreationRequired requires an SPL token charge")
		}
		if paycore.ResolveMint(currency, details.Network) != currency {
			return invalid("ataCreationRequired requires currency to be an SPL token mint address")
		}
	}
	return nil
}

// chargeLegs is the top-level payment of a charge and who pays fees and rent.
type chargeLegs struct {
	primary       solana.PublicKey
	primaryAmount uint64
	payer         solana.PublicKey
}

// appendMemo appends a Memo instruction when memo is non-empty.
func appendMemo(instructions []solana.Instruction, memo string) ([]solana.Instruction, error) {
	if memo == "" {
		return instructions, nil
	}
	ix, err := solanatx.BuildMemoInstruction(memo)
	if err != nil {
		return nil, err
	}
	return append(instructions, ix), nil
}

// solChargeInstructions are the native SOL transfers and memos of a charge.
func solChargeInstructions(authority solana.PublicKey, legs chargeLegs, details paycore.MethodDetails, options BuildOptions) ([]solana.Instruction, error) {
	// SplitAmounts already refused more than MaxSplits; restate the bound
	// where it sizes the allocation so the capacity can never overflow.
	if len(details.Splits) > solanatx.MaxSplits {
		return nil, paycore.NewError(paycore.ErrCodeTooManySplits, "splits exceed the maximum")
	}
	instructions := make([]solana.Instruction, 0, 2+2*len(details.Splits))
	ix, err := solanatx.BuildSOLTransfer(authority, legs.primary, legs.primaryAmount)
	if err != nil {
		return nil, err
	}
	instructions = append(instructions, ix)
	if instructions, err = appendMemo(instructions, options.ExternalID); err != nil {
		return nil, err
	}
	for _, split := range details.Splits {
		splitKey, err := solana.PublicKeyFromBase58(split.Recipient)
		if err != nil {
			return nil, err
		}
		splitAmount, err := parseAmount(split.Amount)
		if err != nil {
			return nil, err
		}
		ix, err := solanatx.BuildSOLTransfer(authority, splitKey, splitAmount)
		if err != nil {
			return nil, err
		}
		instructions = append(instructions, ix)
		if instructions, err = appendMemo(instructions, split.Memo); err != nil {
			return nil, err
		}
	}
	return instructions, nil
}

// splChargeInstructions are the TransferChecked legs, the idempotent ATA
// creations only for splits flagged ataCreationRequired, and the memos.
func splChargeInstructions(
	ctx context.Context,
	authority solana.PublicKey,
	rpcClient solanatx.RPCClient,
	currency string,
	legs chargeLegs,
	details paycore.MethodDetails,
	options BuildOptions,
) ([]solana.Instruction, error) {
	// #42: decimals are required for SPL charges ("MUST be present when
	// currency is a mint address"). Defaulting to 6 would silently build
	// a transfer at the wrong divisor for a non-6-decimal mint, so the
	// challenge is refused before any RPC work.
	if details.Decimals == nil {
		return nil, core.NewError(core.ErrCodeInvalidChallenge,
			"invalid challenge: methodDetails.decimals is required when currency is a mint")
	}
	mint, tokenProgram, err := resolveChargeMint(ctx, rpcClient, currency, details, options)
	if err != nil {
		return nil, err
	}
	sourceATA, err := solanatx.FindAssociatedTokenAddressWithProgram(authority, mint, tokenProgram)
	if err != nil {
		return nil, err
	}
	// SplitAmounts already refused more than MaxSplits; restate the bound
	// where it sizes the allocation so the capacity can never overflow.
	if len(details.Splits) > solanatx.MaxSplits {
		return nil, paycore.NewError(paycore.ErrCodeTooManySplits, "splits exceed the maximum")
	}
	instructions := make([]solana.Instruction, 0, 2+3*len(details.Splits))
	addTransfer := func(owner solana.PublicKey, amount uint64, createTokenAccount bool, memo string) error {
		destATA, err := solanatx.FindAssociatedTokenAddressWithProgram(owner, mint, tokenProgram)
		if err != nil {
			return err
		}
		if createTokenAccount {
			createATA, err := solanatx.BuildCreateAssociatedTokenAccount(legs.payer, owner, mint, tokenProgram)
			if err != nil {
				return err
			}
			instructions = append(instructions, createATA)
		}
		transfer, err := solanatx.BuildTransferChecked(amount, *details.Decimals, sourceATA, mint, destATA, authority, tokenProgram)
		if err != nil {
			return err
		}
		instructions, err = appendMemo(append(instructions, transfer), memo)
		return err
	}
	if err := addTransfer(legs.primary, legs.primaryAmount, false, options.ExternalID); err != nil {
		return nil, err
	}
	for _, split := range details.Splits {
		splitKey, err := solana.PublicKeyFromBase58(split.Recipient)
		if err != nil {
			return nil, err
		}
		splitAmount, err := parseAmount(split.Amount)
		if err != nil {
			return nil, err
		}
		// #20: only create a split ATA when the challenge explicitly flags
		// it. Creating one per split in client-paid mode let a hostile
		// server attach N dust splits and drain N x ~0.002 SOL of rent.
		createTokenAccount := split.AtaCreationRequired != nil && *split.AtaCreationRequired
		if err := addTransfer(splitKey, splitAmount, createTokenAccount, split.Memo); err != nil {
			return nil, err
		}
	}
	return instructions, nil
}

// resolveChargeMint resolves the charge mint and its token program.
func resolveChargeMint(ctx context.Context, rpcClient solanatx.RPCClient, currency string, details paycore.MethodDetails, options BuildOptions) (solana.PublicKey, solana.PublicKey, error) {
	mint, err := solana.PublicKeyFromBase58(paycore.ResolveMint(currency, details.Network))
	if err != nil {
		return solana.PublicKey{}, solana.PublicKey{}, core.WrapError(core.ErrCodeInvalidChallenge, "invalid challenge: currency is not a mint address", err)
	}
	// An omitted tokenProgram is resolved from the mint owner; a failed
	// lookup or an unexpected owner refuses the challenge rather than
	// falling back to the Token Program (draft-solana-charge-00).
	tokenProgram, err := solanatx.ResolveTokenProgram(ctx, rpcClient, mint, details.TokenProgram)
	if err != nil {
		return solana.PublicKey{}, solana.PublicKey{}, core.WrapError(core.ErrCodeInvalidChallenge, "invalid challenge: resolve token program", err)
	}
	// #26: refuse to sign an unknown Token-2022 mint unless explicitly
	// allowed. Token-2022 mints can carry transfer hooks that run arbitrary
	// code on every transfer; the vanilla Token program has no such hook so
	// arbitrary Token-program mints stay first-class.
	if tokenProgram.String() == paycore.Token2022Program &&
		paycore.StablecoinSymbol(currency) == "" &&
		!options.AllowUnknownToken2022 {
		return solana.PublicKey{}, solana.PublicKey{}, core.NewError(core.ErrCodeInvalidConfig,
			"refusing to sign an unknown Token-2022 mint (transfer-hook risk); set AllowUnknownToken2022 to override")
	}
	return mint, tokenProgram, nil
}

// BuildCredentialHeader creates an Authorization header from a challenge.
func BuildCredentialHeader(
	ctx context.Context,
	signer solanatx.Signer,
	rpcClient solanatx.RPCClient,
	challenge core.PaymentChallenge,
) (string, error) {
	return BuildCredentialHeaderWithOptions(ctx, signer, rpcClient, challenge, BuildOptions{})
}

// BuildCredentialHeaderWithOptions creates an Authorization header from a challenge.
func BuildCredentialHeaderWithOptions(
	ctx context.Context,
	signer solanatx.Signer,
	rpcClient solanatx.RPCClient,
	challenge core.PaymentChallenge,
	options BuildOptions,
) (string, error) {
	// #17: refuse to sign a challenge that is not a solana/charge challenge
	// before doing any work. The transport filters before calling, but this is
	// the lower-level exported builder, so it must gate itself.
	if challenge.Method != core.NewMethodName("solana") {
		return "", core.NewError(core.ErrCodeInvalidMethod,
			"challenge method is not \"solana\"")
	}
	if !challenge.Intent.IsCharge() {
		return "", core.NewError(core.ErrCodeInvalidMethod,
			"challenge intent is not a charge")
	}
	// #10: always refuse to sign an expired challenge. Challenges with no
	// expiry are still accepted (the protocol allows omitting it).
	if challenge.IsExpired(time.Now()) {
		return "", core.NewError(core.ErrCodeChallengeExpired,
			"refusing to sign an expired challenge")
	}
	var request intents.ChargeRequest
	if err := challenge.Request.Decode(&request); err != nil {
		return "", err
	}
	var details paycore.MethodDetails
	if request.MethodDetails != nil {
		raw, err := json.Marshal(request.MethodDetails)
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(raw, &details); err != nil {
			return "", err
		}
	}
	// #10: opt-in max-amount cap. Compared in base units, matching how the
	// server reasons about the amount.
	if options.MaxAmountBaseUnits > 0 {
		amount, err := request.ParseAmount()
		if err != nil {
			return "", err
		}
		if amount > options.MaxAmountBaseUnits {
			return "", core.NewError(core.ErrCodeAmountMismatch,
				fmt.Sprintf("challenge amount %d exceeds configured maximum %d", amount, options.MaxAmountBaseUnits))
		}
	}
	// #10: opt-in expected-network pin. Compared canonically so the legacy
	// "mainnet-beta" spelling matches the canonical "mainnet".
	if options.ExpectedNetwork != "" {
		if paycore.ParseSolanaNetwork(details.Network) != paycore.ParseSolanaNetwork(options.ExpectedNetwork) {
			return "", core.NewError(core.ErrCodeWrongNetwork,
				fmt.Sprintf("challenge network %q does not match expected %q", details.Network, options.ExpectedNetwork))
		}
	}
	options.ExternalID = request.ExternalID
	payload, err := BuildChargeTransaction(ctx, signer, rpcClient, request.Amount, request.Currency, request.Recipient, details, options)
	if err != nil {
		return "", err
	}
	credential, err := core.NewPaymentCredential(challenge.ToEcho(), payload)
	if err != nil {
		return "", err
	}
	return core.FormatAuthorization(credential)
}

func parseAmount(value string) (uint64, error) {
	request := intents.ChargeRequest{Amount: strings.TrimSpace(value)}
	return request.ParseAmount()
}

func isNativeSOL(currency string) bool {
	return strings.EqualFold(currency, "sol")
}

// serverFeePayer parses a sponsored challenge's feePayerKey. draft-solana-
// charge-00 fee sponsorship: "The client's account is the transfer authority
// but NOT the fee payer", so a key naming the signer is refused rather than
// letting the signer fund fees and split ATA rent while looking sponsored.
func serverFeePayer(feePayerKey string, signerKey solana.PublicKey) (solana.PublicKey, error) {
	key, err := solana.PublicKeyFromBase58(feePayerKey)
	if err != nil {
		return solana.PublicKey{}, core.WrapError(core.ErrCodeInvalidConfig, "invalid feePayerKey", err)
	}
	if key.Equals(signerKey) {
		return solana.PublicKey{}, core.NewError(core.ErrCodeInvalidConfig,
			"fee payer cannot authorize the payment: feePayerKey names the signer; a sponsored charge needs a separate server fee payer")
	}
	return key, nil
}
