package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRewriteAvoidsSiblingDeclarations(t *testing.T) {
	fixture, err := os.ReadFile("../../examples/legacy/crypto.go")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "crypto.go")
	for path, contents := range map[string][]byte{
		target:                                 fixture,
		filepath.Join(dir, "sibling.go"):       []byte("package legacy\nvar agility = 42\ntype agility_sdk int\n"),
		filepath.Join(dir, "external_test.go"): []byte("package legacy_test\nvar agility_sdk_sdk = 42\n"),
	} {
		if err := os.WriteFile(path, contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	if err := run([]string{"rewrite", "--context", "example.com/test", target}, &output); err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{"import agility_sdk_sdk ", "*agility_sdk_sdk.Client"} {
		if !strings.Contains(output.String(), fragment) {
			t.Fatalf("missing %q in generated source:\n%s", fragment, output.String())
		}
	}
}
