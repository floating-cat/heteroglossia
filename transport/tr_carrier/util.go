package tr_carrier

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/passwordutil"
)

var crlf = []byte{'\r', '\n'}

func toTrojanPasswordHash(password *conf.Password) [56]byte {
	var key [56]byte
	sum := sha256.Sum224([]byte(AuthPassword(password)))
	hex.Encode(key[:], sum[:])
	return key
}

func AuthPassword(password *conf.Password) string {
	return passwordutil.DeriveBase64(password[:], "hg/trojan/auth-password/v1")
}
