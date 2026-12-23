package x402

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/solana-foundation/pay-kit/go/paycore"
)

// scheme_exact_svm.md §1.5: extra.transactionVersions fails closed on
// anything but an array of the integers 0 and 1.
func TestExtraTransactionVersionsFailClosed(t *testing.T) {
	var extra Extra
	if versions, err := extra.TransactionVersions(); err != nil || versions != nil {
		t.Fatalf("absent: %v %v", versions, err)
	}
	set := []paycore.TxVersion{0, 1}
	if err := extra.SetTransactionVersions(&set); err != nil {
		t.Fatal(err)
	}
	if versions, err := extra.TransactionVersions(); err != nil || versions == nil || len(*versions) != 2 {
		t.Fatalf("set [0,1]: %v %v", versions, err)
	}
	if err := extra.SetTransactionVersions(nil); err != nil {
		t.Fatal(err)
	}
	if versions, _ := extra.TransactionVersions(); versions != nil {
		t.Fatal("clearing the versions left them set")
	}
	for _, raw := range []string{`null`, `"0"`, `[0,"1"]`, `{}`} {
		entry := Extra{transactionVersions: json.RawMessage(raw)}
		_, err := entry.TransactionVersions()
		var coded *paycore.Error
		if err == nil || !errors.As(err, &coded) || coded.Code != paycore.ErrCodeUnsupportedTxVersion {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestAcceptsEntryReadsLegacyFieldsAndEchoesOnlyObjectResources(t *testing.T) {
	var entry AcceptsEntry
	raw := `{"scheme":"exact","network":"solana-devnet","maxAmountRequired":"5","maxAge":30,"asset":"a","payTo":"p"}`
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Amount != "5" || entry.MaxTimeoutSeconds != 30 {
		t.Fatalf("legacy names: amount %q timeout %d", entry.Amount, entry.MaxTimeoutSeconds)
	}
	if err := json.Unmarshal([]byte(`{"network":1}`), &entry); err == nil {
		t.Fatal("a mistyped entry decoded")
	}
	entry.SetChallengeResource(json.RawMessage(`"https://x"`))
	if entry.ChallengeResource() != nil {
		t.Fatal("a non-object resource was recorded")
	}
	entry.SetChallengeResource(json.RawMessage(` {"url":"https://x"} `))
	if string(entry.ChallengeResource()) != `{"url":"https://x"}` {
		t.Fatalf("resource %s", entry.ChallengeResource())
	}
	if _, _, err := ParsePaymentSignature(base64.StdEncoding.EncodeToString([]byte(`[`))); err == nil {
		t.Fatal("malformed credential JSON parsed")
	}
}
