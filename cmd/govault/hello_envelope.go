package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

const helloHeaderSize = 53
const helloEnvelopeSize = helloHeaderSize + 256

type helloAccount [sha256.Size]byte

func helloAccountFor(server, accountID string) (helloAccount, error) {
	if server == "" || accountID == "" {
		return helloAccount{}, errors.New("missing Windows Hello account identity")
	}
	h := sha256.New()
	for _, field := range []string{server, accountID} {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(field))))
		h.Write([]byte(field))
	}
	var account helloAccount
	copy(account[:], h.Sum(nil))
	return account, nil
}

func (a helloAccount) header(id []byte) []byte {
	e := make([]byte, helloEnvelopeSize)
	copy(e, "GVWH\x02")
	copy(e[5:37], a[:])
	copy(e[37:helloHeaderSize], id)
	return e
}
func (a helloAccount) candidate() ([]byte, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	return a.header(id[:]), err
}

func passportName(sid, suffix string) string { return sid + "//GoVault//" + suffix }

func (a helloAccount) keyName(e []byte) (string, error) {
	if len(e) != helloEnvelopeSize || (string(e[:5]) != "GVWH\x01" && string(e[:5]) != "GVWH\x02") || !bytes.Equal(e[5:37], a[:]) {
		return "", errors.New("invalid Windows Hello enrollment")
	}
	return "GoVault.Hello.v1." + hex.EncodeToString(a[:]) + "." + hex.EncodeToString(e[37:helloHeaderSize]), nil
}
