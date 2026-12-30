package fleet

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCentralSecretRefsReferenceOnly(t *testing.T) {
	var c CentralConfig
	raw := `{"version":"1","mask_entities":[],"hold_at":0,"block_at":0,"deny_words":[],"secret_refs":{"masking_llm":"ssm:/curlix/prod/llm-key","analyzer":"vault:secret/data/curlix/analyzer#api_key"}}`
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCentral(c); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"version":"1","secret_refs":{"masking_llm":"hunter2"}}`,
		`{"version":"1","llm_api_key":"hunter2"}`,
		`{"version":"1","presidio_url":"https://example.com"}`,
	} {
		var b CentralConfig
		err := json.Unmarshal([]byte(bad), &b)
		if err == nil {
			err = ValidateCentral(b)
		}
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("bad central %s err=%v", bad, err)
		}
	}
}
