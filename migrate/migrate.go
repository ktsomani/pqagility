// Package migrate inventories Go cryptography calls and generates reviewable migrations.
package migrate

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Finding identifies a call and the corresponding migration category.
type Finding struct {
	Path      string `json:"path"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	Symbol    string `json:"symbol"`
	Operation string `json:"operation"`
	Guidance  string `json:"guidance"`
}

type Analyzer struct {
	importer types.Importer
}

// NewAnalyzer caches imported Go package types across files.
func NewAnalyzer() *Analyzer {
	return &Analyzer{importer: standardImporter{
		root: runtime.GOROOT(), source: importer.ForCompiler(token.NewFileSet(), "source", nil),
	}}
}

type standardImporter struct {
	root   string
	source types.Importer
}

func (i standardImporter) Import(path string) (*types.Package, error) {
	if i.root == "" {
		return nil, fmt.Errorf("Go toolchain sources are unavailable; set GOROOT to the output of go env GOROOT")
	}
	if fs.ValidPath(path) && path != "." && !strings.ContainsAny(path, "\\:") {
		location := filepath.Join(i.root, "src", filepath.FromSlash(path))
		if info, err := os.Stat(location); err == nil && info.IsDir() {
			return i.source.Import(path)
		}
	}
	return nil, fmt.Errorf("type information is limited to Go toolchain packages: %q", path)
}

func (a *Analyzer) check(fset *token.FileSet, file *ast.File) (*types.Info, error) {
	info := &types.Info{Uses: make(map[*ast.Ident]types.Object), Defs: make(map[*ast.Ident]types.Object)}
	config := types.Config{Importer: a.importer, Error: func(error) {}}
	_, err := config.Check(file.Name.Name, fset, []*ast.File{file}, info)
	return info, err
}

// Scan inspects one file without executing its code or build steps.
func (a *Analyzer) Scan(path string, source []byte) ([]Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, source, 0)
	if err != nil {
		return nil, err
	}
	findings := []Finding{}
	hasCrypto, err := a.loadCryptoImports(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !hasCrypto {
		return findings, nil
	}
	info, _ := a.check(fset, file)
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		pkg, name := function(info, call.Fun)
		operation, guidance := classify(pkg, name)
		if operation != "" {
			pos := fset.PositionFor(call.Pos(), false)
			findings = append(findings, Finding{path, pos.Line, pos.Column, pkg + "." + name, operation, guidance})
		}
		return true
	})
	return findings, nil
}

func (a *Analyzer) loadCryptoImports(file *ast.File) (bool, error) {
	found := false
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		switch path {
		case "crypto/rsa", "crypto/ecdsa":
			// Resolve the inventory's target packages even when unrelated
			// imports or file-local type errors make the overall check partial.
			if _, err := a.importer.Import(path); err != nil {
				return false, fmt.Errorf("cannot resolve %s: %w", path, err)
			}
			found = true
		}
	}
	return found, nil
}

func function(info *types.Info, fun ast.Expr) (string, string) {
	var ident *ast.Ident
	switch expr := ast.Unparen(fun).(type) {
	case *ast.Ident:
		ident = expr
	case *ast.SelectorExpr:
		ident = expr.Sel
	default:
		return "", ""
	}
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return "", ""
	}
	return fn.Pkg().Path(), fn.Name()
}

func classify(pkg, name string) (operation, guidance string) {
	switch pkg {
	case "crypto/rsa":
		switch name {
		case "EncryptOAEP", "DecryptOAEP", "EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey":
			return "encryption", "Trace the payload, key, and ciphertext consumers. Migrate both ends to a versioned KEM and AEAD envelope."
		case "Decrypt":
			return "encryption", "Resolve the RSA decrypter options and ciphertext consumers before choosing a migration."
		case "Sign", "SignPSS", "VerifyPSS", "SignPKCS1v15", "VerifyPKCS1v15":
			return "signature", "Evaluate ML-DSA or SLH-DSA. Migrate signing, verification, key provisioning, and signature formats together."
		case "GenerateKey", "GenerateMultiPrimeKey":
			return "key_generation", "Determine each key's purpose before provisioning replacement encryption or signing keys."
		}
	case "crypto/ecdsa":
		switch name {
		case "Sign", "SignASN1", "Verify", "VerifyASN1":
			return "signature", "Evaluate ML-DSA or SLH-DSA. Review message encoding, prehashing, key formats, and every verifier."
		case "GenerateKey":
			return "key_generation", "Plan replacement signature key provisioning and verifier rollout."
		}
	}
	return "", ""
}

// RewriteOAEP replaces a standalone pair of RSA-OAEP/SHA-256 wrappers. It
// returns a proposed file for review and never modifies the input.
func (a *Analyzer) RewriteOAEP(path string, source []byte, context string) ([]byte, error) {
	return a.RewriteOAEPInPackage(path, source, context, nil)
}

// SourceFile holds a sibling's path and contents for package-aware rewriting.
type SourceFile struct {
	Path   string
	Source []byte
}

// RewriteOAEPInPackage also considers declarations in the supplied sibling
// files when choosing an import alias for the replacement.
func (a *Analyzer) RewriteOAEPInPackage(path string, source []byte, context string, siblings []SourceFile) ([]byte, error) {
	if context == "" || len(context) > 64<<10 {
		return nil, fmt.Errorf("provide a stable, nonempty application context of at most 64 KiB")
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, source, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	if file.Name.Name == "main" || len(file.Decls) != 3 || len(file.Comments) != 0 || len(file.Imports) != 3 {
		return nil, fmt.Errorf("expected a standalone package file containing exactly two wrappers and three imports, without comments or build constraints")
	}
	info, err := a.check(fset, file)
	if err != nil {
		return nil, fmt.Errorf("type checking proposed input: %w", err)
	}
	calls := make([]*ast.FuncDecl, 0, 2)
	var encrypt, decrypt bool
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		calls = append(calls, fn)
		switch oaepWrapper(info, fn) {
		case "EncryptOAEP":
			encrypt = true
		case "DecryptOAEP":
			decrypt = true
		default:
			return nil, fmt.Errorf("%s is outside the supported OAEP wrapper shape", fn.Name)
		}
	}
	if !encrypt || !decrypt {
		return nil, fmt.Errorf("expected a matched encrypt and decrypt pair")
	}
	names := make(map[string]bool)
	for _, fn := range calls {
		names[fn.Name.Name] = true
	}
	for _, sibling := range siblings {
		parsed, err := parser.ParseFile(fset, sibling.Path, sibling.Source, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse sibling source: %w", err)
		}
		if parsed.Name.Name == file.Name.Name {
			addPackageNames(names, parsed)
		}
	}
	alias := "agility"
	for names[alias] {
		alias += "_sdk"
	}
	output := fmt.Sprintf("package %s\n\nimport %s \"github.com/ktsomani/pqagility/agility\"\n", file.Name, alias)
	for _, fn := range calls {
		method := "Seal"
		if oaepWrapper(info, fn) == "DecryptOAEP" {
			method = "Open"
		}
		output += fmt.Sprintf("\nfunc %s(client *%s.Client, payload []byte) ([]byte, error) {\nreturn client.%s(payload, []byte(%q))\n}\n",
			fn.Name, alias, method, context)
	}
	return format.Source([]byte(output))
}

func addPackageNames(names map[string]bool, file *ast.File) {
	for _, declaration := range file.Decls {
		switch decl := declaration.(type) {
		case *ast.FuncDecl:
			if decl.Recv == nil {
				names[decl.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, item := range decl.Specs {
				switch spec := item.(type) {
				case *ast.TypeSpec:
					names[spec.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						names[name.Name] = true
					}
				}
			}
		}
	}
}

func oaepWrapper(info *types.Info, fn *ast.FuncDecl) string {
	if fn.Name.Name == "_" || fn.Recv != nil || fn.Type.TypeParams != nil || fn.Body == nil || len(fn.Body.List) != 1 {
		return ""
	}
	sig := info.Defs[fn.Name].Type().(*types.Signature)
	params, results := sig.Params(), sig.Results()
	byteSlice := types.NewSlice(types.Universe.Lookup("byte").Type())
	if params.Len() != 2 || results.Len() != 2 ||
		!types.Identical(params.At(1).Type(), byteSlice) ||
		!types.Identical(results.At(0).Type(), byteSlice) ||
		!types.Identical(results.At(1).Type(), types.Universe.Lookup("error").Type()) {
		return ""
	}
	ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return ""
	}
	call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr)
	if !ok || len(call.Args) != 5 {
		return ""
	}
	pkg, name := function(info, call.Fun)
	if pkg != "crypto/rsa" || (name != "EncryptOAEP" && name != "DecryptOAEP") {
		return ""
	}
	hash, ok := ast.Unparen(call.Args[0]).(*ast.CallExpr)
	if !ok || len(hash.Args) != 0 {
		return ""
	}
	hashPkg, hashName := function(info, hash.Fun)
	label, ok := ast.Unparen(call.Args[4]).(*ast.Ident)
	if hashPkg != "crypto/sha256" || hashName != "New" ||
		!isDefaultRand(info, call.Args[1]) ||
		!sameObject(info, call.Args[2], params.At(0)) ||
		!sameObject(info, call.Args[3], params.At(1)) ||
		!ok || info.Uses[label] != types.Universe.Lookup("nil") {
		return ""
	}
	pointer, ok := params.At(0).Type().(*types.Pointer)
	if !ok {
		return ""
	}
	key, ok := pointer.Elem().(*types.Named)
	if !ok || key.Obj().Pkg() == nil || key.Obj().Pkg().Path() != pkg {
		return ""
	}
	if name == "EncryptOAEP" && key.Obj().Name() == "PublicKey" ||
		name == "DecryptOAEP" && key.Obj().Name() == "PrivateKey" {
		return name
	}
	return ""
}

func sameObject(info *types.Info, expr ast.Expr, object types.Object) bool {
	ident, ok := ast.Unparen(expr).(*ast.Ident)
	return ok && info.Uses[ident] == object
}

func isDefaultRand(info *types.Info, expr ast.Expr) bool {
	var ident *ast.Ident
	switch expr := ast.Unparen(expr).(type) {
	case *ast.Ident:
		ident = expr
	case *ast.SelectorExpr:
		ident = expr.Sel
	default:
		return false
	}
	reader, ok := info.Uses[ident].(*types.Var)
	return ok && reader.Pkg() != nil && reader.Pkg().Path() == "crypto/rand" &&
		reader.Parent() == reader.Pkg().Scope() && reader.Name() == "Reader"
}
