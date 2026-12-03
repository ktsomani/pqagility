package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/ktsomani/pqagility/migrate"
)

func scanPR(analyzer *migrate.Analyzer, repo, base string) ([]migrate.Finding, error) {
	head, err := resolveCommit(repo, "HEAD")
	if err != nil {
		return nil, err
	}
	baseID, err := resolveCommit(repo, base)
	if err != nil {
		return nil, err
	}
	diff, err := git(repo, "diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=AMT",
		baseID+"..."+head, "--", ":(top,glob)**/*.go")
	if err != nil {
		return nil, err
	}
	findings := []migrate.Finding{}
	for _, path := range strings.Split(string(diff), "\x00") {
		if path == "" {
			continue
		}
		tree, err := git(repo, "--literal-pathspecs", "ls-tree", "-z", "--full-tree", head, "--", path)
		if err != nil {
			return nil, err
		}
		metadata, _, _ := bytes.Cut(tree, []byte{'\t'})
		fields := strings.Fields(string(metadata))
		if len(fields) != 3 || (fields[0] != "100644" && fields[0] != "100755") || fields[1] != "blob" {
			continue
		}
		length, err := git(repo, "cat-file", "-s", fields[2])
		if err != nil {
			return nil, err
		}
		size, err := strconv.Atoi(strings.TrimSpace(string(length)))
		if err != nil || size < 0 || size > maxSourceSize {
			return nil, fmt.Errorf("expected a Go blob no larger than 4 MiB: %s", path)
		}
		source, err := git(repo, "cat-file", "blob", fields[2])
		if err != nil {
			return nil, err
		}
		found, err := analyzer.Scan(path, source)
		if err != nil {
			return nil, err
		}
		findings = append(findings, found...)
	}
	return findings, nil
}

func resolveCommit(repo, ref string) (string, error) {
	result, err := git(repo, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	return strings.TrimSpace(string(result)), err
}

func git(repo string, args ...string) ([]byte, error) {
	command := exec.Command("git", append([]string{"-C", repo}, args...)...)
	output, err := command.Output()
	if err, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(string(err.Stderr)))
	}
	return output, err
}
