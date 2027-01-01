package opcred

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/NTARI-RAND/sohocloud-protocol/operator"
)

func TestMLDSA65OperatorMetadataLeavesSignaturesDetached(t *testing.T) {
	tx := operator.OperatorTransmission{Algo: "ml-dsa-65", Sig0: make([]byte, 3309), Sig1: make([]byte, 3309)}
	metadata, err := base64.StdEncoding.DecodeString(EncodeOperatorHeader(tx))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(metadata, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["sig0"] != "" || fields["sig1"] != "" {
		t.Fatal("ML-DSA signatures must travel outside the metadata header")
	}

	header := make(http.Header)
	SetOperatorHeaders(header, tx)
	for _, name := range []string{"X-SohoCloud-Operator-Signature-0", "X-SohoCloud-Operator-Signature-1"} {
		data, err := base64.StdEncoding.DecodeString(header.Get(name))
		if err != nil || len(data) != 3309 {
			t.Fatalf("%s did not carry a 3,309-byte signature", name)
		}
	}
}
