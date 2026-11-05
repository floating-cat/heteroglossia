package sq_carrier

import (
	"crypto/sha256"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/passwordutil"
	"github.com/quic-go/quic-go"
)

func toSunnyQUICAuthHash(password *conf.Password) [64]byte {
	var key [64]byte
	sum := sha256.Sum256([]byte(passwordutil.DefaultUsername + ":" + AuthPassword(password)))
	copy(key[:], sum[:])
	return key
}

func AuthPassword(password *conf.Password) string {
	return passwordutil.DeriveBase64(password[:], "hg/sunnyquic/auth-password/v1")
}

// toStatelessResetKey derives the QUIC stateless reset key from the server
// password. The same password always gives the same key. The password is
// stable, so the key stays the same after a reboot, and reset tokens from
// before the reboot stay valid. This does not need extra stored state. A
// dedicated HKDF info string keeps the key separate from the authentication
// hash.
// https://quic-go.net/docs/quic/transport/#stateless-reset
func toStatelessResetKey(password *conf.Password) *quic.StatelessResetKey {
	var key = new(quic.StatelessResetKey)
	derived := passwordutil.DeriveN(password[:], "hg/sunnyquic/quic-stateless-reset-key/v1", len(key))
	copy(key[:], derived)
	return key
}
