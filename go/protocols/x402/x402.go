package x402

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
)

const (
	PaymentRequiredHeader       = "payment-required"
	PaymentResponseHeader       = "payment-response"
	SettlementHeader            = "x-payment-settlement-signature"
	PaymentResponseHeaderLegacy = "x-payment-response"

	X402Version       = 2
	X402VersionLegacy = 1

	ExactScheme        = "exact"
	StablecoinDecimals = 6
	DefaultDecimals    = 6

	DefaultMaxTimeoutSeconds = 300

	solanaNetworkCAIP2 = "solana"
	solanaMainnetCAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
	solanaDevnetCAIP2  = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
	solanaTestnetCAIP2 = "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z"
)

type RPCClient interface {
	SendEncodedTransactionWithOpts(ctx context.Context, b64 string, opts rpc.TransactionOpts) (solana.Signature, error)
	GetSignatureStatuses(ctx context.Context, searchHistory bool, sigs ...solana.Signature) (*rpc.GetSignatureStatusesResult, error)
	GetLatestBlockhash(ctx context.Context, commitment rpc.CommitmentType) (*rpc.GetLatestBlockhashResult, error)
}

type AcceptsEntry struct {
	Protocol          string `json:"protocol"`
	Scheme            string `json:"scheme"`
	Network           string `json:"network"`
	Asset             string `json:"asset"`
	Amount            string `json:"amount"`
	MaxAmountRequired string `json:"maxAmountRequired"`
	PayTo             string `json:"payTo"`
	MaxTimeoutSeconds int    `json:"maxTimeoutSeconds"`
	Extra             Extra  `json:"extra"`

	raw json.RawMessage
	// resource is the challenge's `resource` (PaymentRequired.resource),
	// echoed in the v2 credential so it names the resource it pays for.
	resource json.RawMessage
}

type Extra struct {
	FeePayer        bool   `json:"-"`
	FeePayerSet     bool   `json:"-"`
	FeePayerKey     string `json:"-"`
	Decimals        int    `json:"decimals"`
	DecimalsSet     bool   `json:"-"`
	TokenProgram    string `json:"tokenProgram"`
	Memo            string `json:"memo"`
	RecentBlockhash string `json:"recentBlockhash,omitempty"`

	// transactionVersions is extra.transactionVersions as offered; it is
	// parsed only by TransactionVersions, which fails closed.
	transactionVersions json.RawMessage
	// splits and ataCreationRequired are the split terms as offered; they
	// are parsed only by SplitTerms.PaymentLegs (scheme_exact_svm.md §5).
	splits              json.RawMessage
	ataCreationRequired json.RawMessage
}

// SplitTerms are the entry's split payment terms, unvalidated.
func (e AcceptsEntry) SplitTerms() SplitTerms {
	return SplitTerms{
		PayTo:               e.PayTo,
		Amount:              e.Amount,
		Asset:               e.Asset,
		Splits:              e.Extra.splits,
		AtaCreationRequired: e.Extra.ataCreationRequired,
	}
}

// ReasonUnsupportedTransactionVersion is the x402 reason for a version
// advertisement or transaction outside the accepted set
// (scheme_exact_svm.md §1.5).
const ReasonUnsupportedTransactionVersion = "unsupported_transaction_version"

// TransactionVersions parses extra.transactionVersions: nil when absent
// (the accepted set is [0]), else the list verbatim. Any entry other than
// the JSON integers 0 and 1 ("legacy", a string, null, another number) or
// a non-array fails closed with unsupported_transaction_version
// (scheme_exact_svm.md §1.5: "A client or server MUST treat a field
// containing any non-integer entry ... as invalid and fail closed").
func (x Extra) TransactionVersions() (*[]paycore.TxVersion, error) {
	trimmed := bytes.TrimSpace(x.transactionVersions)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var versions []paycore.TxVersion
	if string(trimmed) == "null" || json.Unmarshal(trimmed, &versions) != nil || versions == nil {
		return nil, paycore.NewError(paycore.ErrCodeUnsupportedTxVersion, fmt.Sprintf(
			"%s: extra.transactionVersions must be an array of the integers 0 and 1, got %s",
			ReasonUnsupportedTransactionVersion, trimmed))
	}
	return &versions, nil
}

// SetTransactionVersions sets extra.transactionVersions on an entry built
// in code (a server's own offer); nil leaves it absent.
func (x *Extra) SetTransactionVersions(versions *[]paycore.TxVersion) error {
	if versions == nil {
		x.transactionVersions = nil
		return nil
	}
	raw, err := json.Marshal(*versions)
	if err != nil {
		return err
	}
	x.transactionVersions = raw
	return nil
}

type rawAcceptsEntry struct {
	Protocol          string    `json:"protocol"`
	Scheme            string    `json:"scheme"`
	Network           string    `json:"network"`
	Asset             string    `json:"asset"`
	Amount            string    `json:"amount"`
	MaxAmountRequired string    `json:"maxAmountRequired"`
	PayTo             string    `json:"payTo"`
	MaxTimeoutSeconds *int      `json:"maxTimeoutSeconds"`
	MaxAge            *int      `json:"maxAge"`
	FeePayer          *bool     `json:"feePayer"`
	Extra             *rawExtra `json:"extra"`
}

type rawExtra struct {
	FeePayer        string `json:"feePayer"`
	Decimals        *int   `json:"decimals"`
	TokenProgram    string `json:"tokenProgram"`
	Memo            string `json:"memo"`
	RecentBlockhash string `json:"recentBlockhash"`

	TransactionVersions json.RawMessage `json:"transactionVersions"`
	Splits              json.RawMessage `json:"splits"`
	AtaCreationRequired json.RawMessage `json:"ataCreationRequired"`
}

func (e *AcceptsEntry) UnmarshalJSON(data []byte) error {
	var r rawAcceptsEntry
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	if r.Extra == nil {
		r.Extra = &rawExtra{}
	}
	// `network` is a required PaymentRequirements field: an offer without
	// it is refused, never signed for a network the client guessed.
	if r.Network == "" {
		return errors.New("invalid payment requirement: missing network")
	}
	e.raw = append(json.RawMessage(nil), data...)
	e.Protocol = r.Protocol
	e.Scheme = r.Scheme
	e.Network = normalizeNetwork(r.Network)
	// RULINGS X1: a term is read from its x402 field only. `amount` and
	// `maxTimeoutSeconds` fall back to the v1 names a legacy credential uses;
	// fields a server adds beside them (`currency`, `recipient`, top-level
	// `tokenProgram`, `decimals`, `recentBlockhash`, `feePayerKey`) are
	// ignored, so the signed transfer pays what the echoed `accepted` names.
	e.Asset = r.Asset
	e.Amount = firstNonEmpty(r.Amount, r.MaxAmountRequired)
	e.MaxAmountRequired = e.Amount
	e.PayTo = r.PayTo
	switch {
	case r.MaxTimeoutSeconds != nil:
		e.MaxTimeoutSeconds = *r.MaxTimeoutSeconds
	case r.MaxAge != nil:
		e.MaxTimeoutSeconds = *r.MaxAge
	default:
		e.MaxTimeoutSeconds = DefaultMaxTimeoutSeconds
	}
	e.Extra.RecentBlockhash = r.Extra.RecentBlockhash
	e.Extra.TokenProgram = r.Extra.TokenProgram
	e.Extra.Memo = r.Extra.Memo
	e.Extra.transactionVersions = r.Extra.TransactionVersions
	e.Extra.splits = r.Extra.Splits
	e.Extra.ataCreationRequired = r.Extra.AtaCreationRequired
	if r.Extra.Decimals != nil {
		e.Extra.Decimals, e.Extra.DecimalsSet = *r.Extra.Decimals, true
	} else {
		e.Extra.Decimals, e.Extra.DecimalsSet = DefaultDecimals, false
	}
	e.Extra.FeePayerKey = r.Extra.FeePayer
	switch {
	case r.FeePayer != nil:
		e.Extra.FeePayer, e.Extra.FeePayerSet = *r.FeePayer, true
	case e.Extra.FeePayerKey != "":
		e.Extra.FeePayer, e.Extra.FeePayerSet = true, true
	default:
		e.Extra.FeePayer, e.Extra.FeePayerSet = false, false
	}
	return nil
}

func (e AcceptsEntry) MarshalJSON() ([]byte, error) {
	if len(e.raw) > 0 {
		return e.raw, nil
	}
	type wireExtra struct {
		FeePayer        string `json:"feePayer,omitempty"`
		Decimals        int    `json:"decimals"`
		TokenProgram    string `json:"tokenProgram"`
		Memo            string `json:"memo"`
		RecentBlockhash string `json:"recentBlockhash,omitempty"`

		TransactionVersions json.RawMessage `json:"transactionVersions,omitempty"`
	}
	type wire struct {
		Protocol          string    `json:"protocol"`
		Scheme            string    `json:"scheme"`
		Network           string    `json:"network"`
		Asset             string    `json:"asset"`
		Amount            string    `json:"amount"`
		MaxAmountRequired string    `json:"maxAmountRequired"`
		PayTo             string    `json:"payTo"`
		MaxTimeoutSeconds int       `json:"maxTimeoutSeconds"`
		Extra             wireExtra `json:"extra"`
	}
	return json.Marshal(wire{
		Protocol:          e.Protocol,
		Scheme:            e.Scheme,
		Network:           e.Network,
		Asset:             e.Asset,
		Amount:            e.Amount,
		MaxAmountRequired: e.MaxAmountRequired,
		PayTo:             e.PayTo,
		MaxTimeoutSeconds: e.MaxTimeoutSeconds,
		Extra: wireExtra{
			FeePayer:        e.Extra.FeePayerKey,
			Decimals:        e.Extra.Decimals,
			TokenProgram:    e.Extra.TokenProgram,
			Memo:            e.Extra.Memo,
			RecentBlockhash: e.Extra.RecentBlockhash,

			TransactionVersions: e.Extra.transactionVersions,
		},
	})
}

func (e AcceptsEntry) RawAccepted() json.RawMessage { return e.raw }

func (e *AcceptsEntry) ClearRaw() { e.raw = nil }

// ChallengeResource is the `resource` of the challenge the entry was offered
// in, verbatim; nil for an entry built in code.
func (e AcceptsEntry) ChallengeResource() json.RawMessage { return e.resource }

// SetChallengeResource records the challenge's `resource` for the credential
// to echo. Anything but a JSON object is ignored.
func (e *AcceptsEntry) SetChallengeResource(resource json.RawMessage) {
	trimmed := bytes.TrimSpace(resource)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		e.resource = append(json.RawMessage(nil), trimmed...)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func normalizeNetwork(network string) string {
	switch network {
	case "":
		return ""
	case solanaNetworkCAIP2, "mainnet", "mainnet-beta":
		return solanaMainnetCAIP2
	case "solana-devnet", "devnet", "localnet":
		return solanaDevnetCAIP2
	case "solana-testnet", "testnet":
		return solanaTestnetCAIP2
	default:
		return network
	}
}

type Credential struct {
	X402Version int               `json:"x402Version"`
	Scheme      string            `json:"scheme,omitempty"`
	Network     string            `json:"network,omitempty"`
	Payload     CredentialPayload `json:"payload"`
	Accepted    *AcceptsEntry     `json:"accepted,omitempty"`
	// Resource is the v2 PaymentPayload `resource`: the challenge's resource,
	// echoed so a server that binds payments to its route can match it.
	Resource   json.RawMessage    `json:"resource,omitempty"`
	Extensions *PaymentExtensions `json:"extensions,omitempty"`
}

type CredentialPayload struct {
	Transaction string `json:"transaction"`
	Signature   string `json:"signature,omitempty"`
	ChallengeID string `json:"challengeId,omitempty"`
	Resource    string `json:"resource,omitempty"`
}

type SettlementResponse struct {
	Success     bool   `json:"success"`
	Transaction string `json:"transaction"`
	Network     string `json:"network"`
	Payer       string `json:"payer"`
	ErrorReason string `json:"errorReason,omitempty"`
}

type ChallengeEnvelope struct {
	X402Version int             `json:"x402Version"`
	Resource    ResourceRef     `json:"resource"`
	Accepts     []AcceptsEntry  `json:"accepts"`
	Extensions  json.RawMessage `json:"extensions,omitempty"`
}

type ResourceRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

func ParsePaymentSignature(header string) (Credential, string, error) {
	decoded, err := base64.StdEncoding.DecodeString(header)
	if err != nil {
		return Credential{}, "", err
	}
	var credential Credential
	if err := json.Unmarshal(decoded, &credential); err != nil {
		return Credential{}, "", err
	}
	if len(credential.Payload.Transaction) == 0 {
		return Credential{}, "", fmt.Errorf("missing transaction payload")
	}
	return credential, credential.Payload.Signature, nil
}

func ExtractDecimals(accepted *AcceptsEntry) int {
	if accepted == nil {
		return DefaultDecimals
	}
	return accepted.Extra.Decimals
}
