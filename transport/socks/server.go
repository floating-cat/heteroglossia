package socks

import (
	"context"
	"io"
	"net"
	"slices"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/transport/reject"
	"github.com/floating-cat/heteroglossia/util/contextutil"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
)

type Server struct {
	userPassword *transport.UserPassword
	targetClient transport.Client
}

var _ transport.Server = (*Server)(nil)

func NewServer(userPassword *transport.UserPassword, targetClient transport.Client) *Server {
	return &Server{userPassword, targetClient}
}

const (
	Version4 byte = 4
	Version5 byte = 5

	helloNoAuthRequired      byte = 0
	helloUsernamePassword    byte = 2
	helloNoAcceptableMethods byte = 0xFF

	authUsernamePasswordVersion byte = 1
	authUsernamePasswordSuccess byte = 0
	authUsernamePasswordFailure byte = 1

	ConnectionCommandConnect byte = 1

	// https://www.rfc-editor.org/info/rfc1928/#section-6
	connectionSucceeded                 byte = 0
	connectionGeneralSOCKSServerFailure byte = 1
	connectionNotAllowedByRuleset       byte = 2
	connectionCommandNotSupported       byte = 7
	connectionAddrTypeNotSupported      byte = 8
	connectionReserved                  byte = 0
)

/*
https://www.rfc-editor.org/info/rfc1928/#section-3
Client Hello

Request
+----+----------+----------+
|VER | NMETHODS | METHODS  |
+----+----------+----------+
| 1  |    1     | 1 to 255 |
+----+----------+----------+

Response
+----+--------+
|VER | METHOD |
+----+--------+
| 1  |   1    |
+----+--------+
*/
var (
	helloNoAuthBytes              = []byte{Version5, helloNoAuthRequired}
	helloUsernamePasswordBytes    = []byte{Version5, helloUsernamePassword}
	helloNoAcceptableMethodsBytes = []byte{Version5, helloNoAcceptableMethods}
)

func (s *Server) ListenAndServe(context.Context) error {
	panic("no implemented")
}

func (s *Server) Serve(ctx context.Context, conn net.Conn) error {
	version, err := ioutil.Read1(conn)
	if err != nil {
		return err
	}
	switch version {
	case Version4:
		log.Info("routing",
			contextutil.SourceTag, conn.RemoteAddr().String(),
			contextutil.InboundTag, "SOCKS4 Proxy",
			contextutil.AccessTag, "unknown",
			contextutil.PolicyTag, "unsupported & rejected")
		return errors.New("SOCKS4 protocol is not supported, only SOCKS5 is supported")
	case Version5:
		ctx = contextutil.WithSourceAndInboundValues(ctx, conn.RemoteAddr().String(), "SOCKS5 Proxy")
		return s.handleClientHelloRequest(ctx, conn)
	default:
		return errors.Newf("SOCKS%v protocol is not supported, only SOCKS5 is supported", version)
	}
}

func (s *Server) handleClientHelloRequest(ctx context.Context, conn net.Conn) error {
	// The version byte of the SOCKS5 protocol is already checked in Serve, so
	// we start to check the 'methods' directly.
	methods, err := ioutil.ReadByUint8(conn)
	if err != nil {
		return err
	}

	switch {
	case s.userPassword.IsEmpty() && slices.Contains(methods, helloNoAuthRequired):
		_, err = errors.WithStack2(conn.Write(helloNoAuthBytes))
	case !s.userPassword.IsEmpty() && slices.Contains(methods, helloUsernamePassword):
		_, err = errors.WithStack2(conn.Write(helloUsernamePasswordBytes))
		if err == nil {
			err = s.handleClientAuthenticationRequest(conn)
		}
	default:
		_, err = conn.Write(helloNoAcceptableMethodsBytes)
		if err != nil {
			return errors.WithStack(err)
		}
		err = errors.New("unsupported or no acceptable methods")
	}
	if err != nil {
		return err
	}
	return s.handleClientConnectionRequest(ctx, conn)
}

/*
https://www.rfc-editor.org/info/rfc1929/#section-2
Client Authentication

Request
+----+------+----------+------+----------+
|VER | ULEN |  UNAME   | PLEN |  PASSWD  |
+----+------+----------+------+----------+
| 1  |  1   | 1 to 255 |  1   | 1 to 255 |
+----+------+----------+------+----------+

Response
+----+--------+
|VER | STATUS |
+----+--------+
| 1  |   1    |
+----+--------+
*/

var authUsernamePasswordSuccessBytes = []byte{authUsernamePasswordVersion, authUsernamePasswordSuccess}
var authUsernamePasswordFailureBytes = []byte{authUsernamePasswordVersion, authUsernamePasswordFailure}

func (s *Server) handleClientAuthenticationRequest(conn net.Conn) error {
	userPasswordFromReq, err := readClientAuthUserPassword(conn)
	if err != nil {
		return err
	}
	if !s.userPassword.Equal(userPasswordFromReq) {
		_, err = conn.Write(authUsernamePasswordFailureBytes)
		return errors.Append(errors.New("incorrect username or password"), err)
	}
	_, err = conn.Write(authUsernamePasswordSuccessBytes)
	return errors.WithStack(err)
}

func readClientAuthUserPassword(r io.Reader) (userPassword *transport.UserPassword, err error) {
	version, err := ioutil.Read1(r)
	if err != nil {
		return
	}
	if version != authUsernamePasswordVersion {
		err = errors.Newf("excepted version %v in the client authentication request, but got %v",
			authUsernamePasswordVersion, version)
		return
	}

	userPassword = &transport.UserPassword{}
	userPassword.Username, err = ioutil.ReadStringByUint8(r)
	if err != nil {
		return
	}
	userPassword.Password, err = ioutil.ReadStringByUint8(r)
	return
}

/*
https://www.rfc-editor.org/info/rfc1928/#section-4
Client Connection

Request
+----+-----+-------+------+----------+----------+
|VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
+----+-----+-------+------+----------+----------+
| 1  |  1  | X'00' |  1   | Variable |    2     |
+----+-----+-------+------+----------+----------+

Response
+----+-----+-------+------+----------+----------+
|VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
+----+-----+-------+------+----------+----------+
| 1  |  1  | X'00' |  1   | Variable |    2     |
+----+-----+-------+------+----------+----------+
*/

var (
	connectionSucceededBytes                 = newConnectionReplyBytes(connectionSucceeded)
	connectionGeneralSOCKSServerFailureBytes = newConnectionReplyBytes(connectionGeneralSOCKSServerFailure)
	connectionNotAllowedBytes                = newConnectionReplyBytes(connectionNotAllowedByRuleset)
	connectionCommandNotSupportedBytes       = newConnectionReplyBytes(connectionCommandNotSupported)
)

// newConnectionReplyBytes returns the response with the reply code.
//
// According to the rfc1928, we need to return the source address/port that
// SOCKS5 server used to connect to the target host, however, we just return
// dummy values here as these values are not useful to a client, and some
// SOCKS5 servers return the dummy values.
// https://stackoverflow.com/q/43013695
// https://stackoverflow.com/q/39990056
// https://stackoverflow.com/q/72753182
func newConnectionReplyBytes(rep byte) []byte {
	return []byte{Version5, rep, connectionReserved, connectionAddressIPv4, 0, 0, 0, 0, 0, 0}
}

func (s *Server) handleClientConnectionRequest(ctx context.Context, conn net.Conn) error {
	_, bs, err := ioutil.ReadN(conn, 3)
	if err != nil {
		return err
	}
	if bs[0] != Version5 {
		return errors.Newf("SOCKS%v protocol is not supported, only SOCKS5 is supported", bs[0])
	}
	if bs[1] != ConnectionCommandConnect {
		_, err = conn.Write(connectionCommandNotSupportedBytes)
		return errors.Append(errors.Newf("the command type %v is not supported, only command type 0x01 is supported", bs[1]), err)
	}

	accessAddr, err := ReadSOCKSLikeAddr(conn)
	if err != nil {
		// Reply only when the address was read in full. A read error means
		// the client stopped sending or the connection broke.
		var addrErr *invalidAddrError
		if errors.As(err, &addrErr) {
			_, writeErr := conn.Write(newConnectionReplyBytes(addrErr.replyCode))
			err = errors.Append(err, writeErr)
		}
		return err
	}

	// Dial before replying, so the reply can tell the client whether the
	// target is reachable.
	targetConn, err := s.targetClient.DialTCP(ctx, accessAddr)
	if err != nil {
		reply := connectionGeneralSOCKSServerFailureBytes
		if errors.Is(err, reject.ErrRejected) {
			reply = connectionNotAllowedBytes
		}
		_, writeErr := conn.Write(reply)
		return errors.Append(err, errors.WithStack(writeErr))
	}
	_, err = conn.Write(connectionSucceededBytes)
	if err != nil {
		_ = targetConn.Close()
		return errors.WithStack(err)
	}
	return ioutil.Pipe(conn, targetConn)
}
