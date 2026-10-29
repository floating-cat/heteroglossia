package netutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path"
	"slices"
	"sync"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/osutil"
	"golang.org/x/crypto/acme"
)

var (
	tlsH2ServerConfigMap    = make(map[string]*tls.Config)
	tlsH3ServerConfigMap    = make(map[string]*tls.Config)
	tlsServerConfigMapMutex sync.Mutex

	h2ALPN = []string{"h2", "http/1.1"}
	h3ALPN = []string{"h3"}

	tlsKeyLogFile = sync.OnceValues(openTLSKeyLogFile)
)

const tlsKeyLogFilepath = "logs/tls_key.log"

// TLSClientConfig returns a new config for TLS connections to host, which
// trusts the certificate in tlsCustomCertFile instead of the system's root
// certificates if it isn't empty.
func TLSClientConfig(host string, tlsCustomCertFile string, tlsKeyLog bool, http3 bool) (*tls.Config, error) {
	var tlsConfig *tls.Config
	if tlsCustomCertFile == "" {
		tlsConfig = &tls.Config{ServerName: host}
	} else {
		certBs, err := ioutil.ReadFile(tlsCustomCertFile)
		if err != nil {
			return nil, err
		}
		certPool := x509.NewCertPool()
		block, _ := pem.Decode(certBs)
		if block == nil {
			return nil, errors.New("fail to decode the TLS certificate file")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		// https://stackoverflow.com/a/73912711
		if len(cert.DNSNames) == 0 {
			return nil, errors.New("no DNSNames in the TLS certificate")
		}
		certPool.AppendCertsFromPEM(certBs)
		tlsConfig = &tls.Config{
			RootCAs:    certPool,
			ServerName: cert.DNSNames[0],
		}
	}
	if tlsKeyLog {
		tlsKeyLogFile, err := tlsKeyLogFile()
		if err != nil {
			return nil, err
		}
		tlsConfig.KeyLogWriter = tlsKeyLogFile
	}
	if http3 {
		tlsConfig.NextProtos = h3ALPN
	} else {
		tlsConfig.NextProtos = h2ALPN
	}
	tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	return tlsConfig, nil
}

// openTLSKeyLogFile opens the file that the TLS keys are logged to, which is
// removed when the program terminates.
func openTLSKeyLogFile() (*os.File, error) {
	err := os.MkdirAll(path.Dir(tlsKeyLogFilepath), 0700)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	file, err := os.OpenFile(tlsKeyLogFilepath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	osutil.RegisterProgramTerminationHandler(func() {
		err := os.Remove(tlsKeyLogFilepath)
		if err != nil {
			log.WarnWithError("fail to remove the file", err, "path", tlsKeyLogFilepath)
		}
	})
	return file, nil
}

func TLSServerConfig(host string, tlsCertKeyPair *conf.TLSCertKeyPair, http3 bool) (*tls.Config, error) {
	tlsServerConfigMapMutex.Lock()
	defer tlsServerConfigMapMutex.Unlock()

	var tlsConfig *tls.Config
	var ok bool
	if http3 {
		tlsConfig, ok = tlsH3ServerConfigMap[host]
	} else {
		tlsConfig, ok = tlsH2ServerConfigMap[host]
	}
	if ok {
		return tlsConfig, nil
	}

	if tlsCertKeyPair == nil {
		// Use context.Background() for reusing the same tls.Config for
		// different server types, otherwise cancel one context can stop
		// tls.Config used by others.
		tlsConfig = tlsConfigWithAutomatedCertificate(context.Background(), host)
	} else {
		cert, err := tls.LoadX509KeyPair(tlsCertKeyPair.CertFile, tlsCertKeyPair.KeyFile)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	}
	tlsConfig.NextProtos = h2ALPN
	if tlsCertKeyPair == nil {
		// The connections of the tls-alpn-01 challenge, which autocert tries
		// first, only offer this protocol, so their handshakes fail without it.
		tlsConfig.NextProtos = slices.Concat(h2ALPN, []string{acme.ALPNProto})
	}
	tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	tlsH3Config := tlsConfig.Clone()
	tlsH3Config.NextProtos = h3ALPN
	tlsH3Config.ClientSessionCache = tls.NewLRUClientSessionCache(0)

	tlsH2ServerConfigMap[host] = tlsConfig
	tlsH3ServerConfigMap[host] = tlsH3Config

	if http3 {
		return tlsH3Config, nil
	}
	return tlsConfig, nil
}

// RespondToPlainHTTP replies the way net/http's HTTPS server does when err,
// from a TLS handshake, shows that the client sent a plain HTTP request
// instead. This is standard behavior for some HTTPS servers.
func RespondToPlainHTTP(err error) {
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
