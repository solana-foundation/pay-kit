package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/paycore/txv1"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/wire"
)

// PreparedActivation is an activation that passed every offline check.
// Transaction is co-signed by the sponsor when one is configured and is
// ready to broadcast; its first signature verifies against its fee payer.
type PreparedActivation struct {
	Request        intents.SubscriptionRequest
	Subscriber     solana.PublicKey
	Transaction    *solana.Transaction
	Authentication intents.SubscriptionAuthentication
}

// VerifyActivation is the offline half of activation verification at now:
// the challenge binding and expiry, the request against this route, the
// activation payload and bearer proof, the activation scope, the fee-payer
// co-signature and the fee payer's signature over the message. Nothing here
// reads the chain, consumes replay state or broadcasts: the host reserves
// the activation signature, broadcasts PreparedActivation.Transaction,
// confirms the landed delegation and stores the proof binding.
//
// A type="proof" access credential is refused: accepting one needs the
// binding a confirmed activation writes, which this server does not keep.
// Hosts verify access against their own binding store, then call
// VerifyActiveSubscription.
func (s *SubscriptionServer) VerifyActivation(credential wire.PaymentCredential, now time.Time) (PreparedActivation, error) {
	challenge := credential.Challenge
	if err := s.verifyChallengeBinding(challenge); err != nil {
		return PreparedActivation{}, err
	}
	request, err := s.verifyRouteTerms(challenge)
	if err != nil {
		return PreparedActivation{}, err
	}
	payload := []byte("null")
	if credential.Payload != nil {
		payload = *credential.Payload
	}
	if isProofPayload(payload) {
		return PreparedActivation{}, subscriptionInvalid(`type="proof" access credentials need the activation binding store, ` +
			"which this server does not keep; VerifyActivation accepts activations only")
	}
	if err := verifyActivationExpiry(challenge.Expires, request.SubscriptionExpires, now); err != nil {
		return PreparedActivation{}, err
	}
	tx, activate, err := s.decodeActivation(payload)
	if err != nil {
		return PreparedActivation{}, err
	}
	subscriber, err := s.extractSubscriber(tx)
	if err != nil {
		return PreparedActivation{}, err
	}
	if err := verifyCredentialSource(credential.Source, subscriber); err != nil {
		return PreparedActivation{}, err
	}
	delegation, _ := subscriptions.FindSubscriptionPDA(s.route.plan, subscriber, s.route.program)
	if err := verifyActivationAuthentication(activate.Authentication, challenge.ID, subscriber, delegation); err != nil {
		return PreparedActivation{}, err
	}
	if err := s.validateActivationScope(tx, request, subscriber); err != nil {
		return PreparedActivation{}, err
	}
	if s.config.FeePayerSigner != nil {
		if err := coSignAsFeePayer(tx, s.config.FeePayerSigner); err != nil {
			return PreparedActivation{}, err
		}
	}
	if err := verifyFeePayerSignature(tx); err != nil {
		return PreparedActivation{}, err
	}
	return PreparedActivation{Request: request, Subscriber: subscriber, Transaction: tx, Authentication: activate.Authentication}, nil
}

func isProofPayload(payload []byte) bool {
	var probe struct {
		Type json.RawMessage `json:"type"`
	}
	if json.Unmarshal(payload, &probe) != nil {
		return false
	}
	return bytes.Equal(bytes.TrimSpace(probe.Type), []byte(`"proof"`))
}

func verifyActivationExpiry(challengeExpires string, subscriptionExpires *string, now time.Time) error {
	if challengeExpires != "" {
		expiresAt, err := time.Parse(time.RFC3339, challengeExpires)
		if err != nil || !expiresAt.After(now) {
			return subscriptionInvalid("Subscription activation challenge has expired")
		}
	}
	if subscriptionExpires == nil {
		return nil
	}
	expiresAt, err := time.Parse(time.RFC3339, *subscriptionExpires)
	if err != nil {
		return subscriptionInvalid("Invalid subscriptionExpires: " + err.Error())
	}
	if !expiresAt.After(now) {
		return subscriptionFailed("Subscription has expired")
	}
	return nil
}

// decodeActivation parses the activation payload and its pull-mode
// transaction, refusing push mode, the Surfpool blockhash off localnet and
// an envelope the route does not accept.
func (s *SubscriptionServer) decodeActivation(payload []byte) (*solana.Transaction, intents.ActivatePayload, error) {
	activate, err := intents.DecodeActivatePayload(payload)
	if err != nil {
		return nil, intents.ActivatePayload{}, subscriptionInvalid(err.Error())
	}
	switch activate.Type {
	case intents.ActivationTransaction:
	case intents.ActivationSignature:
		if s.route.feePayer != nil {
			return nil, intents.ActivatePayload{}, subscriptionInvalid(`type="signature" credentials cannot be used with fee sponsorship`)
		}
		return nil, intents.ActivatePayload{}, subscriptionInvalid(`Push-mode (type="signature") activation is not yet supported by this server. Use type="transaction".`)
	default:
		return nil, intents.ActivatePayload{}, subscriptionInvalid(fmt.Sprintf(
			"Unsupported payload type `%s` (expected `transaction` or `signature`)", activate.Type))
	}
	if activate.Transaction == nil {
		return nil, intents.ActivatePayload{}, subscriptionInvalid("type=\"transaction\" payload missing `transaction` field")
	}
	tx, err := solanatx.DecodeTransactionBase64(*activate.Transaction)
	if err != nil {
		return nil, intents.ActivatePayload{}, subscriptionInvalid("Tx decode: " + err.Error())
	}
	if err := CheckNetworkBlockhash(s.config.Network, tx.Message.RecentBlockhash.String()); err != nil {
		return nil, intents.ActivatePayload{}, err
	}
	if err := checkActivationEnvelope(*activate.Transaction); err != nil {
		return nil, intents.ActivatePayload{}, err
	}
	return tx, activate, nil
}

// checkActivationEnvelope admits the activation's envelope as every other
// verify path does (txv1.CheckEnvelope): a version this route accepts, no
// address lookup tables and the version's limits. A lookup table loads
// accounts the scope check cannot see, so the sponsor must refuse it before
// co-signing. The route advertises no transactionVersions, so version 0.
func checkActivationEnvelope(encoded string) error {
	wire, err := txv1.DecodeBase64(encoded)
	if err != nil {
		return subscriptionInvalid("Tx decode: " + err.Error())
	}
	if _, err := txv1.CheckEnvelope(wire, txv1.DefaultAcceptedVersions); err != nil {
		return subscriptionInvalid(err.Error())
	}
	return nil
}

// extractSubscriber is account_keys[0], or under fee sponsorship the first
// required signer that is neither the sponsor nor the puller.
func (s *SubscriptionServer) extractSubscriber(tx *solana.Transaction) (solana.PublicKey, error) {
	keys := tx.Message.AccountKeys
	if len(keys) == 0 {
		return solana.PublicKey{}, subscriptionInvalid("Activation transaction has no account keys")
	}
	puller := s.route.puller
	if sponsor := s.route.feePayer; sponsor != nil {
		if !keys[0].Equals(*sponsor) {
			return solana.PublicKey{}, subscriptionInvalid(fmt.Sprintf("Activation transaction fee payer must be %s", *sponsor))
		}
		// Account zero is the sponsor; the subscriber is among the other
		// required signers. max keeps the slice valid for a message that
		// declares no signer at all.
		required := max(min(int(tx.Message.Header.NumRequiredSignatures), len(keys)), 1)
		for _, key := range keys[1:required] {
			if !key.Equals(puller) && !key.Equals(*sponsor) {
				return key, nil
			}
		}
		return solana.PublicKey{}, subscriptionInvalid("Could not identify subscriber among transaction signers")
	}
	if keys[0].Equals(puller) {
		return solana.PublicKey{}, subscriptionInvalid("Subscriber cannot equal the server puller")
	}
	return keys[0], nil
}

// verifyCredentialSource implements §Source Verification: a present source
// must be the subscriber's did:pkh:solana DID.
func verifyCredentialSource(source string, subscriber solana.PublicKey) error {
	if source == "" {
		return nil
	}
	const prefix = "did:pkh:solana:"
	rest, ok := strings.CutPrefix(source, prefix)
	chain, address, found := strings.Cut(rest, ":")
	if !ok || !found || chain == "" {
		return subscriptionMismatch("Credential source must be a did:pkh:solana DID")
	}
	key, err := solana.PublicKeyFromBase58(address)
	if err != nil || !key.Equals(subscriber) {
		return subscriptionMismatch("Credential source does not match the activation subscriber")
	}
	return nil
}

// verifyActivationAuthentication requires the bearer proof to bind this
// challenge, the subscriber and its delegation.
func verifyActivationAuthentication(authentication intents.SubscriptionAuthentication, challengeID string, subscriber, delegation solana.PublicKey) error {
	if authentication.ChallengeID != challengeID {
		return subscriptionMismatch("Subscription proof challengeId does not match the activation challenge")
	}
	if authentication.Payer != subscriber.String() {
		return subscriptionMismatch("Subscription proof payer does not match the activation subscriber")
	}
	valid, err := authentication.Verify(delegation.String())
	if err != nil {
		return subscriptionInvalid(err.Error())
	}
	if !valid {
		return subscriptionInvalid("Invalid subscription authentication proof")
	}
	return nil
}

// coSignAsFeePayer signs the fee-payer slot (account key zero).
func coSignAsFeePayer(tx *solana.Transaction, signer solanatx.Signer) error {
	keys := tx.Message.AccountKeys
	if len(keys) == 0 || !keys[0].Equals(signer.PublicKey()) {
		return subscriptionInvalid("Fee payer pubkey not present in activation transaction")
	}
	if len(tx.Signatures) != int(tx.Message.Header.NumRequiredSignatures) {
		return subscriptionInvalid("Activation transaction signatures do not match its required signers")
	}
	if err := solanatx.SignTransaction(tx, signer); err != nil {
		return core.WrapError(core.ErrCodeInvalidConfig, "Fee-payer signing failed", err)
	}
	return nil
}

// verifyFeePayerSignature requires the first signature to verify against
// the fee payer. Only this signature, never a raw signatures[0], may key an
// activation's replay and binding records.
func verifyFeePayerSignature(tx *solana.Transaction) error {
	if len(tx.Signatures) == 0 {
		return subscriptionInvalid("Activation transaction has no signature slot")
	}
	if len(tx.Message.AccountKeys) == 0 {
		return subscriptionInvalid("Activation transaction has no fee payer")
	}
	message, err := tx.Message.MarshalBinary()
	if err != nil {
		return subscriptionInvalid("Activation transaction message does not encode: " + err.Error())
	}
	if !tx.Signatures[0].Verify(tx.Message.AccountKeys[0], message) {
		return subscriptionInvalid("Activation transaction signature does not verify against its message")
	}
	return nil
}
