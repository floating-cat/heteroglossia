package sq_carrier

import (
	"time"

	"github.com/quic-go/quic-go"
)

const (
	// https://github.com/spongebob888/shadowquic/blob/main/PROTOCOL.pdf
	tcpConnectCommand byte = 1 // TCP Connect, followed by a SOCKSADDR
	authCommand       byte = 5 // SunnyQUIC authentication, followed by AUTH_HASH

	// Use 0 and an empty string for active detection.
	connCloseErrCode                            = quic.ApplicationErrorCode(0)
	connCloseErrDesc                            = ""
	streamConnCloseErrCode quic.StreamErrorCode = 0

	// authTimeout is the maximum time that a proxy request waits for the
	// authentication of its connection. After this time, the server rejects the
	// request.
	authTimeout = 15 * time.Second
)
