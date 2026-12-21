// Session challenge checks a client runs before it signs a channel open
// (draft-solana-session-00 §Method Details), the challenged blockhash proof,
// and the open transaction's message version (mpp-specs-txv1).
package client

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore"
	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
)

// maxMintDecimals is the largest decimals an SPL mint carries.
const maxMintDecimals uint8 = 9

// highestBuildableTransactionVersion is the newest message version this
// client builds; version 1 (SIMD-0385) is not implemented yet.
const highestBuildableTransactionVersion = intents.TransactionVersionV0

// invalidChallenge is a challenge refusal, carrying the structured code
// callers branch on.
func invalidChallenge(format string, args ...any) error {
	return core.NewError(core.ErrCodeInvalidChallenge, fmt.Sprintf(format, args...))
}

// ValidateSessionChallenge checks the method details a client relies on
// before it derives or signs an open: network is one of mainnet, devnet and
// localnet; decimals is present and within 0 through 9 (session currencies
// are always mints); tokenProgram, when present, is SPL Token or Token-2022;
// and gracePeriodSeconds, when present, is greater than zero.
func ValidateSessionChallenge(request intents.SessionRequest) error {
	details := request.MethodDetails
	if _, err := paycore.RequireKnownNetwork(details.Network); err != nil {
		return core.WrapError(core.ErrCodeInvalidChallenge, "session challenge network", err)
	}
	if details.Decimals == nil {
		return invalidChallenge("session challenge is missing decimals for its mint")
	}
	if *details.Decimals > maxMintDecimals {
		return invalidChallenge("session challenge decimals %d is outside 0 through %d", *details.Decimals, maxMintDecimals)
	}
	if program := details.TokenProgram; program != nil &&
		*program != paycore.TokenProgram && *program != paycore.Token2022Program {
		return invalidChallenge("session challenge tokenProgram %s is neither SPL Token nor Token-2022", *program)
	}
	if details.GracePeriodSeconds != nil && *details.GracePeriodSeconds == 0 {
		return invalidChallenge("session challenge gracePeriodSeconds must be greater than zero")
	}
	return nil
}

// channelDeployment is the program, ABI version and (V2) hook policy a
// challenge's channel lives under.
type channelDeployment struct {
	deployment paymentchannels.Deployment
	// hooks is the committed hook policy of a V2 channel (all slots
	// disabled when the challenge carries none); nil for V1.
	hooks *paymentchannels.ChannelHooks
}

// resolveSessionDeployment binds channelProgram to a known payment-channels
// deployment and ABI version. Hooks require version 2, and version 2 runs
// on devnet and localnet only.
func resolveSessionDeployment(details intents.SessionMethodDetails) (channelDeployment, error) {
	program, err := solana.PublicKeyFromBase58(details.ChannelProgram)
	if err != nil {
		return channelDeployment{}, invalidChallenge("invalid channelProgram %q: %v", details.ChannelProgram, err)
	}
	deployment, err := paymentchannels.ResolveDeployment(program, details.ChannelVersion)
	if err != nil {
		return channelDeployment{}, core.WrapError(core.ErrCodeInvalidChallenge, "session challenge channel program", err)
	}
	if details.ChannelHooks != nil {
		if deployment.Version() != paymentchannels.ChannelVersion2 {
			return channelDeployment{}, invalidChallenge("channelHooks requires the V2 channel deployment")
		}
		if err := details.ChannelHooks.ValidateForProgram(program); err != nil {
			return channelDeployment{}, core.WrapError(core.ErrCodeInvalidChallenge, "session challenge channelHooks", err)
		}
	}
	if deployment.Version() != paymentchannels.ChannelVersion2 {
		return channelDeployment{deployment: deployment}, nil
	}
	if details.Network == string(paycore.NetworkMainnet) {
		return channelDeployment{}, invalidChallenge("V2 channel deployment supports only devnet and localnet")
	}
	hooks := paymentchannels.ChannelHooks{}
	if details.ChannelHooks != nil {
		hooks = *details.ChannelHooks
	}
	return channelDeployment{deployment: deployment, hooks: &hooks}, nil
}

// BlockhashValidator is the RPC surface VerifyOpenBlockhash needs;
// *rpc.Client satisfies it.
type BlockhashValidator interface {
	IsBlockhashValid(ctx context.Context, blockhash solana.Hash, commitment rpc.CommitmentType) (*rpc.IsValidBlockhashResult, error)
}

// OpenBlockhash is a blockhash proven live on the client's own cluster.
//
// A transaction is bound to a cluster only by its blockhash, and the server
// requires the open to use the challenge's recentBlockhash. That value is
// untrusted: a hash from another cluster would make the signed open valid
// there rather than on the network the deposit was approved for. Obtain one
// only from VerifyOpenBlockhash or OpenBlockhashFromClientCluster.
type OpenBlockhash struct {
	hash solana.Hash
}

// VerifyOpenBlockhash returns the challenge's recentBlockhash once rpcClient,
// which serves the cluster the client means to pay on, confirms it is live.
func VerifyOpenBlockhash(ctx context.Context, rpcClient BlockhashValidator, request intents.SessionRequest) (OpenBlockhash, error) {
	challenged := request.MethodDetails.RecentBlockhash
	if challenged == nil || *challenged == "" {
		return OpenBlockhash{}, invalidChallenge(
			"session challenge is missing recentBlockhash; a new-channel challenge must provide it")
	}
	hash, err := solana.HashFromBase58(*challenged)
	if err != nil {
		return OpenBlockhash{}, invalidChallenge("invalid challenged recentBlockhash %q: %v", *challenged, err)
	}
	result, err := rpcClient.IsBlockhashValid(ctx, hash, rpc.CommitmentConfirmed)
	if err != nil {
		return OpenBlockhash{}, fmt.Errorf("could not check the challenged recentBlockhash: %w", err)
	}
	if result == nil || !result.Value {
		return OpenBlockhash{}, invalidChallenge(
			"challenge recentBlockhash %s is not a live blockhash on the client's cluster", hash)
	}
	return OpenBlockhash{hash: hash}, nil
}

// OpenBlockhashFromClientCluster wraps a blockhash the caller fetched from
// its own cluster (e.g. for a top-up). Never pass a value read from a
// challenge here; use VerifyOpenBlockhash.
func OpenBlockhashFromClientCluster(hash solana.Hash) OpenBlockhash {
	return OpenBlockhash{hash: hash}
}

// Hash returns the proven blockhash.
func (b OpenBlockhash) Hash() solana.Hash { return b.hash }

// negotiateOpenVersion picks the message version of an open (mpp-specs-txv1
// Transaction Versions): "Clients MUST build one of the advertised versions
// and SHOULD build the highest one their signer can produce." An absent
// advertisement is [0]; a present empty one is refused (RULINGS T2).
func negotiateOpenVersion(
	advertised *[]intents.TransactionVersion,
	maxSignable *intents.TransactionVersion,
) (intents.TransactionVersion, error) {
	accepted := []intents.TransactionVersion{intents.TransactionVersionV0}
	if advertised != nil {
		accepted = append([]intents.TransactionVersion(nil), (*advertised)...)
	}
	if len(accepted) == 0 {
		return 0, fmt.Errorf("the counterparty advertises no transaction version (transactionVersions is empty)")
	}
	sort.Slice(accepted, func(i, j int) bool { return accepted[i] > accepted[j] })
	signable := accepted[:0:0]
	for _, version := range accepted {
		if maxSignable == nil || version <= *maxSignable {
			signable = append(signable, version)
		}
	}
	if len(signable) == 0 {
		return 0, fmt.Errorf("the server accepts transaction versions [%s] but the signer signs up to version %d",
			joinVersions(accepted), *maxSignable)
	}
	for _, version := range signable {
		if version <= highestBuildableTransactionVersion {
			return version, nil
		}
	}
	return 0, fmt.Errorf("the server accepts transaction versions [%s] but this client builds up to version %d",
		joinVersions(accepted), highestBuildableTransactionVersion)
}

// joinVersions renders versions for an error message.
func joinVersions(versions []intents.TransactionVersion) string {
	parts := make([]string, len(versions))
	for i, version := range versions {
		parts[i] = strconv.FormatUint(uint64(version), 10)
	}
	return strings.Join(parts, ", ")
}
