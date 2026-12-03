package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/ktsomani/pqagility/agility"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	keys := make([]agility.Key, 0, 3)
	for _, item := range []struct{ id, suite string }{
		{"classic-1", agility.Classical}, {"hybrid-1", agility.Hybrid}, {"pqc-1", agility.PostQuantum},
	} {
		key, err := agility.GenerateKey(item.id, item.suite)
		if err != nil {
			return err
		}
		keys = append(keys, key)
	}
	payload := bytes.Repeat([]byte("invoice payload\n"), 1024)
	context := []byte("example.com/billing/invoice/v1")
	var history [][]byte
	for _, phase := range []string{"01-classical", "02-hybrid", "03-pqc"} {
		data, err := os.ReadFile(filepath.Join("examples", "rollout", "policy", phase+".json"))
		if err != nil {
			return err
		}
		var policy agility.Policy
		if err := json.Unmarshal(data, &policy); err != nil {
			return err
		}
		client, err := agility.New(policy, keys, nil)
		if err != nil {
			return err
		}
		envelope, err := client.Seal(payload, context)
		if err != nil {
			return err
		}
		history = append(history, envelope)
		for _, item := range history {
			opened, err := client.Open(item, context)
			if err != nil {
				return err
			}
			if !bytes.Equal(payload, opened) {
				return fmt.Errorf("payload changed during phase %s", phase)
			}
		}
		fmt.Printf("%s wrote %d envelope bytes with %s and read all %d envelopes\n",
			phase, len(envelope), policy.WriteKey, len(history))
	}
	return nil
}
