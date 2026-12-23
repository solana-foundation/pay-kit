package main

// Surfpool-gated end-to-end test: boots the real playground handler against
// the hosted Solana Payment Sandbox, funds a wallet through the faucet
// cheatcodes, opens a payment channel on the /sessions/stream 402 (client
// pre-signs, server completes the fee-payer signature and broadcasts),
// streams the metered SSE chunks, commits a voucher through the side
// channel, and polls /sessions/receipt until the idle-close watchdog settles
// the channel on-chain. Skips explicitly (never silently passes) when the
// sandbox is unreachable or under -short.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/rpc"

	"github.com/solana-foundation/pay-kit/go/paycore/paymentchannels"
	"github.com/solana-foundation/pay-kit/go/protocols/mpp/client"
	core "github.com/solana-foundation/pay-kit/go/protocols/mpp/core"
)

// sandboxRPCURL resolves the sandbox endpoint, honoring the harness override.
func sandboxRPCURL() string {
	if url := os.Getenv("MPP_HARNESS_RPC_URL"); url != "" {
		return url
	}
	return "https://402.surfnet.dev:8899"
}

// The public hosted sandbox can lag the repo's generated payment-channels ABI.
// Keep explicit MPP_HARNESS_RPC_URL runs strict; only skip the default hosted
// endpoint on the known ABI-drift signature.
func hostedPaymentChannelsABIDrift(body string) bool {
	if os.Getenv("MPP_HARNESS_RPC_URL") != "" {
		return false
	}
	if !strings.Contains(body, paymentchannels.ProgramID) {
		return false
	}
	// NotEnoughAccountKeys: pre-rename deployments missing newer accounts.
	// Custom error 0x104 (invalidRecipientCount) on a well-formed open: the
	// deployment predates the openSlot open-arg, so it misparses the arg
	// bytes that follow gracePeriod as the recipients count.
	return strings.Contains(body, "NotEnoughAccountKeys") ||
		strings.Contains(body, "custom program error: 0x104")
}

// requireSandbox skips the test explicitly when the sandbox is unreachable.
func requireSandbox(t *testing.T) *rpc.Client {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping surfpool e2e in -short mode")
	}
	url := sandboxRPCURL()
	rpcClient := rpc.New(url)
	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := rpcClient.GetLatestBlockhash(probeCtx, rpc.CommitmentConfirmed); err != nil {
		t.Skipf("surfpool sandbox unreachable at %s: %v", url, err)
	}
	return rpcClient
}

func TestPlaygroundSessionE2ESurfpool(t *testing.T) {
	rpcClient := requireSandbox(t)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	feePayer, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatalf("generate fee payer: %v", err)
	}
	a := &app{
		network:   "localnet",
		rpcURL:    sandboxRPCURL(),
		recipient: feePayer.PublicKey().String(),
		secretKey: "playground-e2e-secret-0123456789abc",
		feePayer:  feePayer,
		rpcClient: rpcClient,
		repoRoot:  t.TempDir(),

		replayStore: core.NewMemoryStore(),
	}
	bootstrapFunding(a)

	handler, shutdown, err := newApp(a)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	t.Cleanup(shutdown)
	httpServer := httptest.NewServer(handler)
	t.Cleanup(httpServer.Close)

	// Fund the paying wallet through the playground's own faucet endpoint.
	payer, err := solana.NewRandomPrivateKey()
	if err != nil {
		t.Fatalf("generate payer: %v", err)
	}
	airdrop(t, httpServer.URL, payer.PublicKey().String())

	// 1. Unauthenticated request: 402 with a session challenge carrying a
	// recent blockhash from the sandbox.
	streamURL := httpServer.URL + "/sessions/stream"
	response, body := playgroundRequest(t, http.MethodGet, streamURL, "", "")
	if response.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("expected 402, got %d: %s", response.StatusCode, body)
	}
	challenge, request, err := client.ParseSessionChallenge(response.Header.Get(core.WWWAuthenticateHeader))
	if err != nil {
		t.Fatalf("ParseSessionChallenge: %v", err)
	}
	blockhash, err := client.VerifyOpenBlockhash(ctx, rpcClient, request)
	if err != nil {
		t.Fatalf("VerifyOpenBlockhash: %v", err)
	}

	// 2. Open: the client derives the channel and partial-signs as the payer;
	// the playground completes the fee-payer signature and broadcasts.
	sessionSigner, err := client.NewEphemeralSessionSigner()
	if err != nil {
		t.Fatalf("NewEphemeralSessionSigner: %v", err)
	}
	opener, err := client.CreatePaymentChannelSessionOpener(request, payer, sessionSigner, blockhash,
		client.ClientSignedOpen(1_000_000), client.PaymentChannelSessionOpenOptions{})
	if err != nil {
		t.Fatalf("CreatePaymentChannelSessionOpener: %v", err)
	}
	openAuthorization, err := client.SerializeSessionCredential(challenge, opener.Action)
	if err != nil {
		t.Fatalf("serialize open credential: %v", err)
	}
	response, body = playgroundRequest(t, http.MethodGet, streamURL, "", openAuthorization)
	if response.StatusCode != http.StatusOK {
		if hostedPaymentChannelsABIDrift(body) {
			t.Skipf("hosted Surfpool payment-channels program ABI is behind the repo generated client: %s", body)
		}
		t.Fatalf("open failed: %d %s", response.StatusCode, body)
	}
	if !strings.Contains(body, "payment channel") || !strings.Contains(body, "[DONE]") {
		t.Fatalf("stream body missing chunks or sentinel: %s", body)
	}
	channelID := opener.Session.ChannelIDString()

	// 3. Side-channel reserve + commit for the seven streamed chunks.
	directive := struct {
		DeliveryID string `json:"deliveryId"`
	}{}
	response, body = playgroundRequest(t, http.MethodPost, httpServer.URL+"/__402/session/deliveries",
		`{"sessionId":"`+channelID+`","amount":"700"}`, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("reserve failed: %d %s", response.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &directive); err != nil || directive.DeliveryID == "" {
		t.Fatalf("reserve directive = %s (%v)", body, err)
	}
	voucher, err := opener.Session.PrepareIncrement(700)
	if err != nil {
		t.Fatalf("PrepareIncrement: %v", err)
	}
	voucherJSON, err := json.Marshal(voucher)
	if err != nil {
		t.Fatalf("marshal voucher: %v", err)
	}
	response, body = playgroundRequest(t, http.MethodPost, httpServer.URL+"/__402/session/commit",
		`{"deliveryId":"`+directive.DeliveryID+`","voucher":`+string(voucherJSON)+`}`, "")
	if response.StatusCode != http.StatusOK || !strings.Contains(body, `"committed"`) {
		t.Fatalf("commit failed: %d %s", response.StatusCode, body)
	}
	if err := opener.Session.RecordVoucher(voucher); err != nil {
		t.Fatalf("RecordVoucher: %v", err)
	}

	// 4. The idle-close watchdog settles on-chain ~2s after the last
	// voucher; poll the receipt endpoint the way the web app does.
	receipt := struct {
		Sealed           bool    `json:"sealed"`
		Cumulative       string  `json:"cumulative"`
		SettledSignature *string `json:"settledSignature"`
	}{}
	deadline := time.Now().Add(60 * time.Second)
	for {
		response, body = playgroundRequest(t, http.MethodGet,
			httpServer.URL+"/sessions/receipt/"+channelID, "", "")
		if response.StatusCode == http.StatusOK {
			if err := json.Unmarshal([]byte(body), &receipt); err != nil {
				t.Fatalf("receipt body = %s (%v)", body, err)
			}
			if receipt.Sealed && receipt.SettledSignature != nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("receipt never sealed: %d %s", response.StatusCode, body)
		}
		time.Sleep(time.Second)
	}
	if receipt.Cumulative != "700" {
		t.Fatalf("settled cumulative = %s, want 700", receipt.Cumulative)
	}

	// 5. The settle transaction confirmed on-chain.
	settleSignature, err := solana.SignatureFromBase58(*receipt.SettledSignature)
	if err != nil {
		t.Fatalf("settled signature %q invalid: %v", *receipt.SettledSignature, err)
	}
	confirmDeadline := time.Now().Add(30 * time.Second)
	for {
		statuses, err := rpcClient.GetSignatureStatuses(ctx, true, settleSignature)
		if err == nil && len(statuses.Value) > 0 && statuses.Value[0] != nil {
			if statuses.Value[0].Err != nil {
				t.Fatalf("settlement failed on-chain: %+v", statuses.Value[0].Err)
			}
			break
		}
		if time.Now().After(confirmDeadline) {
			t.Fatalf("settlement %s never confirmed", settleSignature)
		}
		time.Sleep(time.Second)
	}
}

// playgroundRequest performs one HTTP request against the playground under
// test and returns the response plus its body.
// airdropAttempts bounds the faucet retries. A freshly forked Surfnet
// fetches the USDC mint from its datasource on first use; under a full
// parallel `go test ./...` that first call can outlast the playground's
// 8-second RPC timeout, so a timed-out airdrop is retried, never waited on
// without limit.
const airdropAttempts = 3

// airdrop funds address through the playground's own faucet endpoint.
func airdrop(t *testing.T, baseURL, address string) {
	t.Helper()
	var status int
	var body string
	for attempt := 1; attempt <= airdropAttempts; attempt++ {
		var response *http.Response
		response, body = playgroundRequest(t, http.MethodPost, baseURL+"/api/v1/faucet/airdrop",
			`{"address":"`+address+`"}`, "")
		status = response.StatusCode
		if status == http.StatusOK {
			return
		}
		t.Logf("faucet airdrop attempt %d/%d: %d %s", attempt, airdropAttempts, status, body)
	}
	t.Fatalf("faucet airdrop failed after %d attempts: %d %s", airdropAttempts, status, body)
}

func playgroundRequest(t *testing.T, method, url, body, authorization string) (*http.Response, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if authorization != "" {
		request.Header.Set(core.AuthorizationHeader, authorization)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	raw, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return response, string(raw)
}
