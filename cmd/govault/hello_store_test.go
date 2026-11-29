package main

import (
	"bytes"
	"errors"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"os"
	"testing"
)

func TestHelloEnrollmentWithoutTrustedIdentity(t *testing.T) {
	s := helloStore{dir: t.TempDir(), server: func(string) string { return "" }}
	if err := s.enroll("abc", nil, "", nil); !errors.Is(err, govaultui.ErrHelloUnsupported) {
		t.Fatalf("old account did not fall back: %v", err)
	}
	if err := os.WriteFile(s.receipt("abc"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.enroll("abc", nil, "", nil); err == nil || errors.Is(err, govaultui.ErrHelloUnsupported) {
		t.Fatalf("existing enrollment allowed downgrade: %v", err)
	}
}
func TestHelloEnrollmentLifecycle(t *testing.T) {
	dir := t.TempDir()
	keys := map[string][]byte{}
	var deleteFails bool
	var opens int
	adapter := func() *helloStore {
		return &helloStore{dir: dir, server: func(string) string { return "https://vault.test" }, create: func(a helloAccount, e, raw []byte, _ string) error {
			name, err := a.keyName(e)
			if err != nil {
				return err
			}
			keys[name] = bytes.Clone(raw)
			return nil
		}, decrypt: func(a helloAccount, e []byte, _ string) ([]byte, error) {
			opens++
			name, err := a.keyName(e)
			return bytes.Clone(keys[name]), err
		}, remove: func(a helloAccount, e []byte) error {
			if deleteFails {
				return errors.New("provider busy")
			}
			name, err := a.keyName(e)
			delete(keys, name)
			return err
		}}
	}
	s := adapter()
	raw := bytes.Repeat([]byte{7}, 64)
	commit := func(f func() error) error { return f() }
	if err := s.enroll("abc", raw, "", func(func() error) error { return errors.New("publication refused") }); err == nil || len(keys) != 0 {
		t.Fatal("failed publication retained key")
	}
	if err := s.enroll("abc", raw, "", commit); err != nil {
		t.Fatal(err)
	}
	s = adapter()
	got, err := s.unlock("abc", "")
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("restart decrypt", err)
	}
	a, _ := helloAccountFor(s.server("abc"), "abc")
	path := s.envelope(a)
	e, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 4, 5} {
		e[i] ^= 1
		if err = os.WriteFile(path, e, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = s.unlock("abc", ""); err == nil || opens != 1 {
			t.Fatal("opened provider despite invalid header")
		}
		e[i] ^= 1
	}
	if err = os.WriteFile(path, e, 0600); err != nil {
		t.Fatal(err)
	}
	receipt, err := os.ReadFile(s.receipt("abc"))
	if err != nil {
		t.Fatal(err)
	}
	receipt[0] ^= 1
	if err = os.WriteFile(s.receipt("abc"), receipt, 0600); err != nil {
		t.Fatal(err)
	}
	stale, _ := a.keyName(a.header(receipt[:16]))
	keys[stale] = nil
	deleteFails = true
	if err = s.revoke("abc"); err == nil || len(keys) != 2 {
		t.Fatal("lost retry state")
	}
	deleteFails = false
	if err = s.revoke("abc"); err != nil || len(keys) != 0 {
		t.Fatal("retry failed", err)
	}
	if err = s.revoke("abc"); err != nil {
		t.Fatal(err)
	}
	if err = s.enroll("abc", raw, "", func(f func() error) error {
		if err := s.revoke("abc"); err != nil {
			return err
		}
		return f()
	}); err == nil || len(keys) != 0 {
		t.Fatal("published after invalidation")
	}
}
