package tlsutil

import (
	"crypto/tls"
	"io"

	"github.com/floating-cat/heteroglossia/util/errors"
)

// RespondIfPlainHTTP checks err from a TLS handshake. If err shows that the
// client sent a plain HTTP request, it replies the same way as the HTTPS server
// of net/http. This is standard behavior for some HTTPS servers.
func RespondIfPlainHTTP(err error) {
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) && recordErr.Conn != nil && tlsRecordHeaderLooksLikeHTTP(recordErr.RecordHeader) {
		_, _ = io.WriteString(recordErr.Conn,
			"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	}
}

// tlsRecordHeaderLooksLikeHTTP is a copy of the unexported function of the
// same name in net/http.
func tlsRecordHeaderLooksLikeHTTP(hdr [5]byte) bool {
	switch string(hdr[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		return true
	}
	return false
}
