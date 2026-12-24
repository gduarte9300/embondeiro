package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newSecret() string { b := make([]byte, 20); _, _ = rand.Read(b); return b32.EncodeToString(b) }

func totp(secret string, step int64) string {
	k, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	h := hmac.New(sha1.New, k)
	_ = binary.Write(h, binary.BigEndian, step)
	s := h.Sum(nil)
	o := s[19] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1000000)
}

// checkTOTP accepts the current code and one step of clock drift (RFC 6238).
func checkTOTP(secret, code string, now time.Time) bool {
	code = strings.ReplaceAll(code, " ", "")
	ok := 0
	for d := int64(-1); d <= 1; d++ {
		ok |= subtle.ConstantTimeCompare([]byte(totp(secret, now.Unix()/30+d)), []byte(code))
	}
	return len(code) == 6 && ok == 1
}
