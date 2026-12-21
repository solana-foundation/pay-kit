package paycore

import (
	"encoding/json"
	"testing"
)

func TestTxVersionsParseStrictly(t *testing.T) {
	var got *[]TxVersion
	if err := json.Unmarshal([]byte(`[1, 0]`), &got); err != nil || len(*got) != 2 || (*got)[0] != TxVersionV1 {
		t.Fatalf("[1, 0]: %v %v", got, err)
	}
	for _, bad := range []string{`["legacy"]`, `["1"]`, `[2]`, `[true]`, `[1.0]`, `[1e0]`, `1`, `{}`} {
		var versions *[]TxVersion
		if err := json.Unmarshal([]byte(bad), &versions); err == nil {
			t.Errorf("%s parsed as %v", bad, *versions)
		}
	}
	out, err := json.Marshal([]TxVersion{TxVersionV0, TxVersionV1})
	if err != nil || string(out) != "[0,1]" {
		t.Fatalf("marshal = %s %v", out, err)
	}
}

