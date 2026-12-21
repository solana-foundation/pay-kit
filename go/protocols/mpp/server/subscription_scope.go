package server

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

// activationScope walks an activation's instructions once
// (§Authorization Scope Verification) and records where each allowed
// instruction sits.
type activationScope struct {
	server     *SubscriptionServer
	request    intents.SubscriptionRequest
	subscriber solana.PublicKey
	keys       []solana.PublicKey
	// sponsor is account key zero under fee sponsorship, nil otherwise.
	sponsor *solana.PublicKey

	subscription   solana.PublicKey
	authority      solana.PublicKey
	subscribeIndex int
	transferIndex  int
	ataIndex       int
	sawMemo        bool
	sawLimit       bool
	sawPrice       bool
}

// accountAt resolves an instruction's position-th account, or false when
// the instruction has fewer accounts or the index is out of range.
func (a *activationScope) accountAt(accounts []uint16, position int) (solana.PublicKey, bool) {
	if position >= len(accounts) || int(accounts[position]) >= len(a.keys) {
		return solana.PublicKey{}, false
	}
	return a.keys[accounts[position]], true
}

// accountsEqual reports whether the instruction's accounts at 0..len-1
// equal want; a zero key in want skips that position.
func (a *activationScope) accountsEqual(accounts []uint16, want []solana.PublicKey) bool {
	for position, expected := range want {
		if expected.IsZero() {
			continue
		}
		actual, ok := a.accountAt(accounts, position)
		if !ok || !actual.Equals(expected) {
			return false
		}
	}
	return true
}

// validateActivationScope is the static scope check: exactly one subscribe
// and one transfer_subscription on the pinned program, in that order, bound
// to this route; optional compute budget, one idempotent subscriber ATA
// creation before subscribe and the externalId memo; nothing else. The
// required signers are exactly the fee payer, the subscriber and the puller.
func (s *SubscriptionServer) validateActivationScope(tx *solana.Transaction, request intents.SubscriptionRequest, subscriber solana.PublicKey) error {
	keys := tx.Message.AccountKeys
	if len(keys) == 0 {
		return subscriptionInvalid("Activation transaction has no account keys")
	}
	scope := activationScope{
		server: s, request: request, subscriber: subscriber, keys: keys,
		subscribeIndex: -1, transferIndex: -1, ataIndex: -1,
	}
	if sponsor := s.route.feePayer; sponsor != nil {
		if !keys[0].Equals(*sponsor) {
			return subscriptionInvalid(fmt.Sprintf("Activation transaction fee payer must be %s", *sponsor))
		}
		scope.sponsor = &keys[0]
	}
	scope.subscription, _ = subscriptions.FindSubscriptionPDA(s.route.plan, subscriber, s.route.program)
	scope.authority, _ = subscriptions.FindSubscriptionAuthorityPDA(subscriber, s.route.mint, s.route.program)
	for index, ix := range tx.Message.Instructions {
		if int(ix.ProgramIDIndex) >= len(keys) {
			return subscriptionInvalid("Activation instruction has an invalid program index")
		}
		if err := scope.check(index, keys[ix.ProgramIDIndex], ix.Accounts, ix.Data); err != nil {
			return err
		}
	}
	if err := scope.checkOrder(); err != nil {
		return err
	}
	return s.checkActivationSigners(tx, subscriber)
}

func (a *activationScope) check(index int, program solana.PublicKey, accounts []uint16, data []byte) error {
	switch program.String() {
	case subscriptions.ComputeBudgetProgramID:
		return a.checkComputeBudget(data)
	case subscriptions.MemoProgramID:
		if a.sawMemo || a.request.ExternalID == nil || *a.request.ExternalID != string(data) {
			return subscriptionInvalid("Activation memo does not match challenge externalId")
		}
		a.sawMemo = true
		return nil
	case subscriptions.AssociatedTokenProgramID:
		return a.checkATACreation(index, accounts, data)
	}
	route := a.server.route
	if !program.Equals(route.program) {
		return subscriptionInvalid(fmt.Sprintf("Unsupported program %s in activation tx", program))
	}
	if len(data) == 0 {
		return subscriptionInvalid("Activation tx contains an empty subscriptions-program instruction")
	}
	switch data[0] {
	case subscriptions.InstructionInitializeSubscriptionAuthority:
		return subscriptionInvalid("initialize_subscription_authority is not allowed in an activation tx")
	case subscriptions.InstructionSubscribe:
		return a.checkSubscribe(index, accounts)
	case subscriptions.InstructionTransferSubscription:
		return a.checkTransfer(index, accounts, data)
	default:
		return subscriptionInvalid(fmt.Sprintf("Unsupported subscriptions instruction %d in activation tx", data[0]))
	}
}

func (a *activationScope) checkComputeBudget(data []byte) error {
	switch {
	case len(data) == 5 && data[0] == 2:
		if a.sawLimit {
			return subscriptionInvalid("Activation tx contains multiple compute-unit-limit instructions")
		}
		a.sawLimit = true
		if binary.LittleEndian.Uint32(data[1:5]) > MaxActivationComputeUnits {
			return subscriptionInvalid(fmt.Sprintf("Activation compute unit limit exceeds %d", MaxActivationComputeUnits))
		}
	case len(data) == 9 && data[0] == 3:
		if a.sawPrice {
			return subscriptionInvalid("Activation tx contains multiple compute-unit-price instructions")
		}
		a.sawPrice = true
		limit := MaxUnsponsoredComputeUnitPrice
		if a.sponsor != nil {
			limit = MaxSponsoredComputeUnitPrice
		}
		if binary.LittleEndian.Uint64(data[1:9]) > limit {
			return subscriptionInvalid("Activation compute unit price exceeds cap")
		}
	default:
		return subscriptionInvalid("Unsupported compute-budget instruction in activation tx")
	}
	return nil
}

func (a *activationScope) checkATACreation(index int, accounts []uint16, data []byte) error {
	if a.ataIndex >= 0 || !bytes.Equal(data, []byte{1}) || len(accounts) != 6 {
		return subscriptionInvalid("Only one idempotent subscriber ATA creation is allowed in activation tx")
	}
	route := a.server.route
	system := solana.MustPublicKeyFromBase58(subscriptions.SystemProgramID)
	want := []solana.PublicKey{{}, {}, a.subscriber, route.mint, system, route.tokenProg}
	if !a.accountsEqual(accounts, want) {
		return subscriptionInvalid("ATA creation does not match the activation subscriber and mint")
	}
	a.ataIndex = index
	return nil
}

func (a *activationScope) checkSubscribe(index int, accounts []uint16) error {
	if a.subscribeIndex >= 0 {
		return subscriptionInvalid("Activation tx contains multiple subscribe instructions")
	}
	payerOK := len(accounts) == 8
	if len(accounts) == 9 {
		payer, ok := a.accountAt(accounts, 8)
		payerOK = ok && a.sponsor != nil && payer.Equals(*a.sponsor)
	}
	route := a.server.route
	system := solana.MustPublicKeyFromBase58(subscriptions.SystemProgramID)
	want := []solana.PublicKey{a.subscriber, {}, route.plan, a.subscription, a.authority, system, {}, route.program}
	if !payerOK || !a.accountsEqual(accounts, want) {
		return subscriptionInvalid("subscribe accounts do not match the challenged activation")
	}
	a.subscribeIndex = index
	return nil
}

func (a *activationScope) checkTransfer(index int, accounts []uint16, data []byte) error {
	if a.transferIndex >= 0 {
		return subscriptionInvalid("Activation tx contains multiple transfer_subscription instructions")
	}
	if len(accounts) != 10 || len(data) != subscriptions.TransferDataLen {
		return subscriptionInvalid("transfer_subscription does not match the Codama v0.5 schema")
	}
	route := a.server.route
	want := []solana.PublicKey{
		a.subscription, route.plan, a.authority,
		subscriptions.FindAssociatedTokenAddress(a.subscriber, route.mint, route.tokenProg),
		subscriptions.FindAssociatedTokenAddress(route.recipient, route.mint, route.tokenProg),
		route.puller, route.mint, route.tokenProg,
		subscriptions.FindEventAuthorityPDA(route.program), route.program,
	}
	if !a.accountsEqual(accounts, want) {
		return subscriptionInvalid("transfer_subscription accounts do not match the challenged activation")
	}
	transfer, err := subscriptions.DecodeTransferData(data)
	if err != nil {
		return subscriptionInvalid(err.Error())
	}
	amount, err := intents.ParsePositiveInteger(a.request.Amount, "amount")
	if err != nil {
		return subscriptionInvalid("Challenge amount must be a u64")
	}
	if transfer.Amount != amount || !transfer.Delegator.Equals(a.subscriber) || !transfer.Mint.Equals(route.mint) {
		return subscriptionInvalid("transfer_subscription data does not match the challenged activation")
	}
	a.transferIndex = index
	return nil
}

func (a *activationScope) checkOrder() error {
	switch {
	case a.subscribeIndex < 0:
		return subscriptionInvalid("Activation tx is missing subscribe instruction")
	case a.transferIndex < 0:
		return subscriptionInvalid("Activation tx is missing transfer_subscription instruction")
	case a.transferIndex < a.subscribeIndex:
		return subscriptionInvalid("subscribe must precede transfer_subscription in activation tx")
	case a.ataIndex > a.subscribeIndex:
		return subscriptionInvalid("Activation setup instructions must precede subscribe")
	case (a.request.ExternalID != nil) != a.sawMemo:
		return subscriptionInvalid("Activation transaction memo does not match challenge externalId")
	}
	return nil
}

// checkActivationSigners requires the required signers to be exactly the
// fee payer, the subscriber and the puller, each with a signature slot.
func (s *SubscriptionServer) checkActivationSigners(tx *solana.Transaction, subscriber solana.PublicKey) error {
	keys := tx.Message.AccountKeys
	feePayer := keys[0]
	if s.route.feePayer == nil && !feePayer.Equals(subscriber) {
		return subscriptionInvalid("Activation transaction fee payer must be the subscriber")
	}
	expected := uniqueSortedKeys([]solana.PublicKey{feePayer, subscriber, s.route.puller})
	required := int(tx.Message.Header.NumRequiredSignatures)
	if required > len(keys) || len(tx.Signatures) != required {
		return subscriptionInvalid("Activation transaction signers must be exactly the fee payer, subscriber and puller")
	}
	actual := uniqueSortedKeys(keys[:required])
	if len(actual) != required || len(actual) != len(expected) {
		return subscriptionInvalid("Activation transaction signers must be exactly the fee payer, subscriber and puller")
	}
	for i := range expected {
		if !actual[i].Equals(expected[i]) {
			return subscriptionInvalid("Activation transaction signers must be exactly the fee payer, subscriber and puller")
		}
	}
	return nil
}

func uniqueSortedKeys(keys []solana.PublicKey) []solana.PublicKey {
	out := make([]solana.PublicKey, 0, len(keys))
	for _, key := range keys {
		duplicate := false
		for _, seen := range out {
			duplicate = duplicate || seen.Equals(key)
		}
		if !duplicate {
			out = append(out, key)
		}
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}
