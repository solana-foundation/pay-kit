package batchsettlement

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	solana "github.com/gagliardetto/solana-go"
)

const testConfig = `{"payer":"GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB","payerAuthorizer":"GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB",` +
	`"receiver":"CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY","token":"4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",` +
	`"withdrawDelay":3600,"salt":"42","openSlot":341000000}`

const testVoucher = `{"channelId":"Hjg2PDgLxYDiQWRHrJeeY9V9iNyebM9MWutoA67eivsZ","maxClaimableAmount":"4000","expiresAt":0,"signature":"sig"}`

func TestWireRoundTripIsCanonical(t *testing.T) {
	raw := `{"type":"voucher","channelConfig":` + testConfig + `,"voucher":` + testVoucher + `,"unknown":1,"amount":null}`
	out, err := WireRoundTrip(ShapePayload, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "unknown") || strings.Contains(string(out), "amount\"") || !strings.HasPrefix(string(out), `{"channelConfig":{"openSlot":341000000`) {
		t.Fatalf("not canonical: %s", out)
	}
}

func TestWireRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		shape WireShape
		raw   string
		code  Code
	}{
		"refund without voucher": {ShapePayload, `{"type":"refund","channelConfig":` + testConfig + `}`, CodePayloadType},
		"fractional withdraw delay": {ShapeRequirements, `{"network":"n","amount":"1","asset":"a","payTo":"p","maxTimeoutSeconds":1,` +
			`"extra":{"feePayer":"f","withdrawDelay":900.5,"tokenProgram":"t"}}`, CodeWithdrawDelayOutOfRange},
		"numeric amount":  {ShapePayload, `{"type":"voucher","channelConfig":` + testConfig + `,"voucher":` + strings.Replace(testVoucher, `"4000"`, `4000`, 1) + `}`, ""},
		"unknown variant": {ShapePayload, `{"type":"close","channelConfig":` + testConfig + `}`, ""},
		"legacy version": {ShapeRequirements, `{"network":"n","amount":"1","asset":"a","payTo":"p","maxTimeoutSeconds":1,` +
			`"extra":{"feePayer":"f","withdrawDelay":900,"tokenProgram":"t","transactionVersions":["legacy"]}}`, ""},
	} {
		_, err := WireRoundTrip(tc.shape, []byte(tc.raw))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if code, coded := CodeOf(err); tc.code != "" && code != tc.code {
			t.Fatalf("%s: got %v", name, err)
		} else if tc.code == "" && (coded || !errors.Is(err, ErrWire)) {
			t.Fatalf("%s: want a wire error, got %v", name, err)
		}
	}
}

func TestRedemptionBatchBounds(t *testing.T) {
	claim := `{"channelId":"c","channelConfig":` + testConfig + `,"voucher":` + testVoucher + `}`
	for count, ok := range map[int]bool{0: false, 1: true, V1MaxClaimChannels: true, V1MaxClaimChannels + 1: false} {
		claims := strings.TrimSuffix(strings.Repeat(claim+",", count), ",")
		_, err := WireRoundTrip(ShapeRedemption, []byte(fmt.Sprintf(`{"type":"claim","claims":[%s]}`, claims)))
		if (err == nil) != ok {
			t.Fatalf("%d claims: %v", count, err)
		}
	}
}

func TestCorrectiveStateNeedsTheClientsOwnSignature(t *testing.T) {
	payer, stranger := newKeySigner(2), newKeySigner(5)
	channel := &Channel{ID: newKeySigner(6).PublicKey(), Config: ChannelConfig{PayerAuthorizer: payer.PublicKey().String()}, Charged: 1000, Deposit: 9000}
	corrective := func(signer keySigner, signed, charged string) Requirements {
		amount, _ := ParseAmount(signed, "signed")
		voucher, err := SignVoucher(signer, channel.ID, amount)
		if err != nil {
			t.Fatal(err)
		}
		return Requirements{Extra: Extra{
			ChannelState: &ChannelStateSnapshot{ChannelID: channel.ID.String(), ChargedCumulativeAmount: &charged},
			VoucherState: &VoucherState{SignedMaxClaimable: signed, Signature: voucher.Signature},
		}}
	}
	if _, err := channel.AdoptCorrectiveState(corrective(stranger, "3000", "3000")); codeOf(t, err) != CodeVoucherSignature {
		t.Fatalf("foreign proof: %v", err)
	}
	if _, err := channel.AdoptCorrectiveState(corrective(payer, "3000", "4000")); codeOf(t, err) != CodeCumulativeAmountMismatch {
		t.Fatalf("charged above proof: %v", err)
	}
	if adopted, err := channel.AdoptCorrectiveState(corrective(payer, "3000", "2000")); err != nil || adopted != 2000 || channel.Charged != 2000 {
		t.Fatalf("own proof: %d %v", adopted, err)
	}
}

func TestClientRefusesServerSignedOffers(t *testing.T) {
	w := newWorld(t, nil)
	requirements := w.requirements()
	server, operator := VoucherSignerServer, solana.PublicKey{9}.String()
	requirements.Extra.VoucherSigner, requirements.Extra.Operator = &server, &operator
	if _, err := ResolveTermsWithTokenProgram(requirements, w.tokenPgm, nil); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("server-signed offer: %v", err)
	}
	other := solana.PublicKey{8}
	if _, err := ResolveTermsWithTokenProgram(w.requirements(), other, nil); codeOf(t, err) != CodeTokenProgram {
		t.Fatalf("token program not owning the mint: %v", err)
	}
}

func TestParseUnits(t *testing.T) {
	for amount, want := range map[string]string{"0.001": "1000", "1": "1000000", "0": "0"} {
		if got, err := parseUnits(amount, 6); err != nil || got != want {
			t.Fatalf("%s: %s %v", amount, got, err)
		}
	}
	for _, amount := range []string{"0.0000001", "-1", "1e3", ".5", "5.", "+1"} {
		if _, err := parseUnits(amount, 6); err == nil {
			t.Fatalf("%s accepted", amount)
		}
	}
}
