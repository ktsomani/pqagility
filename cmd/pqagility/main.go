package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ktsomani/pqagility/migrate"
)

const (
	usage         = "usage: pqagility scan PATH... | pqagility scan --base REF REPO | pqagility rewrite --context NAME FILE.go"
	maxSourceSize = 4 << 20
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, output io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	analyzer := migrate.NewAnalyzer()
	switch args[0] {
	case "scan":
		flags := flag.NewFlagSet("scan", flag.ContinueOnError)
		base := flags.String("base", "", "scan Go files changed on HEAD since its merge base with this ref")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() == 0 || (*base != "" && flags.NArg() != 1) {
			return errors.New(usage)
		}
		if *base != "" {
			findings, err := scanPR(analyzer, flags.Arg(0), *base)
			if err != nil {
				return err
			}
			return writeFindings(output, findings)
		}
		findings := []migrate.Finding{}
		visited := make(map[string]bool)
		for _, root := range flags.Args() {
			metadata, err := os.Lstat(root)
			if err != nil {
				return err
			}
			if !metadata.IsDir() && (!metadata.Mode().IsRegular() || filepath.Ext(root) != ".go") {
				return fmt.Errorf("expected a directory or regular Go file: %s", root)
			}
			err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() && path != filepath.Clean(root) && (entry.Name() == "vendor" || strings.HasPrefix(entry.Name(), ".")) {
					return filepath.SkipDir
				}
				if !entry.Type().IsRegular() || filepath.Ext(path) != ".go" {
					return nil
				}
				absolute, err := filepath.Abs(path)
				if err != nil || visited[absolute] {
					return err
				}
				visited[absolute] = true
				source, err := readSource(path)
				if err != nil {
					return err
				}
				found, err := analyzer.Scan(filepath.ToSlash(path), source)
				if err != nil {
					return err
				}
				findings = append(findings, found...)
				return nil
			})
			if err != nil {
				return err
			}
		}
		return writeFindings(output, findings)
	case "rewrite":
		flags := flag.NewFlagSet("rewrite", flag.ContinueOnError)
		context := flags.String("context", "", "stable application data domain")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 1 || *context == "" {
			return errors.New(usage)
		}
		path := flags.Arg(0)
		source, err := readSource(path)
		if err != nil {
			return err
		}
		siblings, err := readSiblings(path)
		if err != nil {
			return err
		}
		replacement, err := analyzer.RewriteOAEPInPackage(path, source, *context, siblings)
		if err != nil {
			return err
		}
		_, err = output.Write(replacement)
		return err
	default:
		return errors.New(usage)
	}
}

func readSiblings(path string) ([]migrate.SourceFile, error) {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var siblings []migrate.SourceFile
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || filepath.Ext(name) != ".go" ||
			name == filepath.Base(path) || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		sibling := filepath.Join(dir, name)
		source, err := readSource(sibling)
		if err != nil {
			return nil, err
		}
		siblings = append(siblings, migrate.SourceFile{Path: sibling, Source: source})
	}
	return siblings, nil
}

func readSource(path string) ([]byte, error) {
	metadata, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !metadata.Mode().IsRegular() || metadata.Size() > maxSourceSize {
		return nil, fmt.Errorf("expected a regular file no larger than 4 MiB: %s", path)
	}
	return os.ReadFile(path)
}

func writeFindings(output io.Writer, findings []migrate.Finding) error {
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(findings)
}
