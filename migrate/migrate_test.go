package migrate

import (
	"os"
	"strings"
	"testing"
)

func TestScanAndRewrite(t *testing.T) {
	source, err := os.ReadFile("../examples/legacy/crypto.go")
	if err != nil {
		t.Fatal(err)
	}
	analyzer := NewAnalyzer()
	findings, err := analyzer.Scan("crypto.go", source)
	if err != nil || len(findings) != 2 {
		t.Fatalf("scan got %v, %v", findings, err)
	}
	for _, finding := range findings {
		if finding.Operation != "encryption" || finding.Line <= 0 {
			t.Fatalf("invalid encryption finding: %+v", finding)
		}
	}
	out, err := analyzer.RewriteOAEP("crypto.go", source, "example.com/team/data/v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"func Encrypt", "func Decrypt", "client.Seal", "client.Open", "example.com/team/data/v1"} {
		if !strings.Contains(string(out), text) {
			t.Fatalf("missing %q in rewrite:\n%s", text, out)
		}
	}
	for _, replacement := range []string{"[]byte(\"wire-label\")", "nil[:0]"} {
		unsupported := strings.Replace(string(source), "plaintext, nil)", "plaintext, "+replacement+")", 1)
		if _, err := analyzer.RewriteOAEP("crypto.go", []byte(unsupported), "example.com/team/data/v1"); err == nil {
			t.Fatalf("rewrote unsupported OAEP argument %s", replacement)
		}
	}
}

func TestScanResolvesAliasesAndShadowing(t *testing.T) {
	const source = `package example
import (
  ec "crypto/ecdsa"
  "crypto/rand"
)
type local struct{}
func (local) SignASN1() {}
func Sign(key *ec.PrivateKey, digest []byte) {
  ec.SignASN1(rand.Reader, key, digest)
  ec := local{}
  ec.SignASN1()
}

func TestScanErrorsWhenCryptoTypesAreUnavailable(t *testing.T) {
	analyzer := &Analyzer{importer: standardImporter{}}
	source := []byte("package example\nimport \"crypto/rsa\"\nvar _ = rsa.EncryptOAEP\n")
	findings, err := analyzer.Scan("crypto.go", source)
	if findings != nil || err == nil || !strings.Contains(err.Error(), "GOROOT") {
		t.Fatalf("expected an actionable toolchain error, got %v, %v", findings, err)
	}
}
`
	findings, err := NewAnalyzer().Scan("crypto.go", []byte(source))
	if err != nil || len(findings) != 1 || findings[0].Symbol != "crypto/ecdsa.SignASN1" || findings[0].Operation != "signature" {
		t.Fatalf("scan got %v, %v", findings, err)
	}
}
