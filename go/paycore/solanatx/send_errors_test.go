package solanatx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/system"
	"github.com/gagliardetto/solana-go/rpc"
)

// The errors are the ones the real RPC client makes of a node's answer.
func TestSendErrorsSayWhetherTheTransactionWasSent(t *testing.T) {
	key := solana.NewWallet().PublicKey()
	tx, err := NewV0Transaction([]solana.Instruction{system.NewTransferInstruction(1, key, key).Build()}, solana.Hash{1}, solana.TransactionPayer(key))
	if err != nil {
		t.Fatalf("NewV0Transaction: %v", err)
	}
	tx.Signatures = []solana.Signature{{1}}
	send := func(url string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := SendTransaction(ctx, rpc.New(url), tx)
		return err
	}
	rpcError := func(code int, message string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":%q}}`, code, message)
	}

	cases := []struct {
		name             string
		status           int
		body             string
		refused, notSent bool
	}{
		{"preflight", 200, rpcError(-32002, "Transaction simulation failed"), true, true},
		{"signature verification", 200, rpcError(-32003, "Transaction signature verification failure"), true, true},
		{"invalid params", 200, rpcError(-32602, "invalid transaction"), true, true},
		{"already processed", 200, rpcError(-32002, "Transaction simulation failed: This transaction has already been processed"), false, false},
		{"rate limit", 429, "slow down", false, true},
		{"rate limit as JSON-RPC", 429, rpcError(429, "slow down"), false, true},
		{"rate limit with a provider's code", 429, rpcError(-32007, "50/second request limit reached"), false, true},
		{"access denied", 403, "forbidden", false, true},
		{"unhealthy node", 200, rpcError(-32005, "Node is unhealthy"), false, true},
		{"internal error", 200, rpcError(-32603, "Internal error"), false, false},
		{"bad gateway", 502, "bad gateway", false, false},
	}
	check := func(t *testing.T, err error, refused, notSent bool) {
		t.Helper()
		if err == nil {
			t.Fatal("expected a send error")
		}
		if IsRefused(err) != refused || IsNotSent(err) != notSent {
			t.Fatalf("%T %v: refused %v, not sent %v", err, err, IsRefused(err), IsNotSent(err))
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer node.Close()
			check(t, send(node.URL), tc.refused, tc.notSent)
		})
	}
	t.Run("answer lost", func(t *testing.T) {
		done := make(chan struct{})
		node := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))
		defer node.Close()
		defer close(done)
		check(t, send(node.URL), false, false)
	})
	t.Run("connection refused", func(t *testing.T) {
		node := httptest.NewServer(nil)
		node.Close()
		check(t, send(node.URL), false, true)
	})
	t.Run("connection never made", func(t *testing.T) {
		node, err := net.Listen("tcp", "127.0.0.1:0") // takes the call, never shakes hands
		if err != nil {
			t.Fatal(err)
		}
		defer node.Close()
		check(t, send("https://"+node.Addr().String()), false, true)
	})
	if IsNotSent(nil) || IsRefused(nil) {
		t.Fatal("a send without error was sent")
	}
}
