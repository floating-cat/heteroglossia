package http

import (
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/floating-cat/heteroglossia/transport"
)

const (
	ProxyAuthHeaderKey = "Proxy-Authorization"
	BasicAuthPrefix    = "Basic "
)

func HasValidProxyAuth(r *http.Request, authToken string) bool {
	authHeader := r.Header.Get(ProxyAuthHeaderKey)
	if authHeader == "" {
		return false
	}
	return basicAuthEqual(authHeader, authToken)
}

func basicAuthEqual(authHeader string, authToken string) bool {
	// The auth scheme is case-insensitive.
	// https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Proxy-Authorization#auth-scheme
	if len(authHeader) < len(BasicAuthPrefix) || !strings.EqualFold(authHeader[:len(BasicAuthPrefix)], BasicAuthPrefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(authHeader[len(BasicAuthPrefix):]), []byte(authToken)) == 1
}

func toBasicAuthToken(userPassword *transport.UserPassword) *string {
	if userPassword.IsEmpty() {
		return nil
	}
	authToken := base64.StdEncoding.EncodeToString([]byte(userPassword.Username + ":" + userPassword.Password))
	return &authToken
}
