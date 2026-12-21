package client

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"

	"github.com/solana-foundation/pay-kit/go/internal/testutil"
	"github.com/solana-foundation/pay-kit/go/paycore/solanatx"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/intents"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/program/subscriptions"
)

func activationTx(t *testing.T, activation SubscriptionActivation) *solana.Transaction {
	t.Helper()
	payload, err := intents.DecodeActivatePayload(*activation.Credential.Payload)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := solanatx.DecodeTransactionBase64(*payload.Transaction)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestActivationHonoursOptionsAndChallengeHints(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	sponsor := testutil.NewPrivateKey().PublicKey()
	blockhash := solana.Hash{7}
	request := requestFor(plan, nil)
	details := request["methodDetails"].(map[string]any)
	details["feePayer"], details["feePayerKey"], details["recentBlockhash"] = true, sponsor.String(), blockhash.String()
	limit, price, initID := uint32(123_456), uint64(42), int64(77)
	// No SubscriptionAuthority on chain: the init id option skips the lookup.
	rpcClient := activationRPC(plan, signer.PublicKey())
	authority, _ := subscriptions.FindSubscriptionAuthorityPDA(signer.PublicKey(), plan.mint, subscriptions.DefaultProgramID())
	delete(rpcClient.MintOwners, authority.String())
	activation, err := BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challengeFor(t, request),
		BuildSubscriptionActivationOptions{ComputeUnitLimit: &limit, ComputeUnitPrice: &price, SubscriptionAuthorityInitID: &initID})
	if err != nil {
		t.Fatal(err)
	}
	tx := activationTx(t, activation)
	if !tx.Message.AccountKeys[0].Equals(sponsor) || tx.Message.RecentBlockhash != blockhash {
		t.Fatalf("fee payer %s blockhash %s", tx.Message.AccountKeys[0], tx.Message.RecentBlockhash)
	}
	gotLimit := binary.LittleEndian.Uint32(tx.Message.Instructions[0].Data[1:5])
	gotPrice := binary.LittleEndian.Uint64(tx.Message.Instructions[1].Data[1:9])
	if gotLimit != limit || gotPrice != price {
		t.Fatalf("budget %d/%d, want %d/%d", gotLimit, gotPrice, limit, price)
	}
	if len(rpcClient.Sent) != 0 {
		t.Fatal("the client broadcast something while building an activation")
	}
}

func TestActivationInitializesAMissingAuthorityOrFails(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	rpcClient := activationRPC(plan, signer.PublicKey())
	authority, _ := subscriptions.FindSubscriptionAuthorityPDA(signer.PublicKey(), plan.mint, subscriptions.DefaultProgramID())
	delete(rpcClient.MintOwners, authority.String())
	_, err := BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challengeFor(t, requestFor(plan, nil)),
		BuildSubscriptionActivationOptions{})
	if err == nil || !strings.Contains(err.Error(), "still missing after init") {
		t.Fatalf("authority never appears: %v", err)
	}
	if len(rpcClient.Sent) != 1 || rpcClient.Sent[0].Message.Instructions[0].Data[0] != subscriptions.InstructionInitializeSubscriptionAuthority {
		t.Fatalf("broadcast %d transactions, want the authority init", len(rpcClient.Sent))
	}

	rpcClient = activationRPC(plan, signer.PublicKey())
	delete(rpcClient.MintOwners, authority.String())
	rpcClient.SendErr = errors.New("rpc down")
	if _, err := BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challengeFor(t, requestFor(plan, nil)),
		BuildSubscriptionActivationOptions{}); err == nil || !strings.Contains(err.Error(), "broadcast") {
		t.Fatalf("init broadcast failure: %v", err)
	}

	rpcClient = activationRPC(plan, signer.PublicKey())
	rpcClient.MintOwners[authority.String()] = solana.SystemProgramID
	if _, err := BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challengeFor(t, requestFor(plan, nil)),
		BuildSubscriptionActivationOptions{}); err == nil || !strings.Contains(err.Error(), "not owned by the subscriptions program") {
		t.Fatalf("foreign authority owner: %v", err)
	}
	rpcClient = activationRPC(plan, signer.PublicKey())
	rpcClient.AccountData[authority.String()] = []byte{1}
	if _, err := BuildSubscriptionActivationCredential(context.Background(), signer, rpcClient, challengeFor(t, requestFor(plan, nil)),
		BuildSubscriptionActivationOptions{}); err == nil {
		t.Fatal("a malformed authority account was used")
	}
}

func TestActivationOnlySignsForTheTrustedProgram(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	other := testutil.NewPrivateKey().PublicKey()
	_, err := BuildSubscriptionActivationCredential(context.Background(), signer, activationRPC(plan, signer.PublicKey()),
		challengeFor(t, requestFor(plan, nil)), BuildSubscriptionActivationOptions{TrustedProgram: &other})
	if err == nil {
		t.Fatal("an activation was signed for an untrusted program")
	}
}

func TestSubscriptionAccessCredentialCarriesTheProof(t *testing.T) {
	plan := newPlanFixture()
	signer := keySigner{key: testutil.NewPrivateKey()}
	challenge := challengeFor(t, requestFor(plan, nil))
	proof, err := SignSubscriptionAuthentication(signer, challenge.ID, "delegation")
	if err != nil {
		t.Fatal(err)
	}
	credential, err := BuildSubscriptionAccessCredential(challenge, "delegation", proof)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := intents.ParseSubscriptionAccessPayload(*credential.Payload)
	if err != nil || payload.SubscriptionDelegation != "delegation" {
		t.Fatalf("payload %+v %v", payload, err)
	}
	if ok, err := payload.Authentication.Verify("delegation"); !ok || err != nil {
		t.Fatalf("proof %v %v", ok, err)
	}
	if _, err := SignSubscriptionAuthentication(failingSigner{pub: signer.PublicKey()}, challenge.ID, "delegation"); err == nil {
		t.Fatal("a signer failure was swallowed")
	}
}
