package agility

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestXWingDraft11KnownAnswer(t *testing.T) {
	vector, err := os.ReadFile("testdata/xwing-draft11-capsule.hex")
	if err != nil {
		t.Fatal(err)
	}
	capsule, err := hex.DecodeString(strings.Join(strings.Fields(string(vector)), ""))
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
	want, _ := hex.DecodeString("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")
	open, err := (xwing{}).BindPrivate(seed)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := open(capsule)
	if err != nil || !bytes.Equal(shared, want) {
		t.Fatalf("X-Wing draft vector mismatch: %v", err)
	}
}
