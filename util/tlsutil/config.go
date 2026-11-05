package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path"
	"sync"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/errors"
	"github.com/floating-cat/heteroglossia/util/ioutil"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/osutil"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var (
	tlsServerConfigMap      = make(map[tlsServerConfigKey]*tls.Config)
	tlsServerConfigMapMutex sync.Mutex

	tlsKeyLogFile = sync.OnceValues(openTLSKeyLogFile)
)

type tlsServerConfigKey struct {
	host  string
	http3 bool
}

const tlsKeyLogFilepath = "logs/tls_key.log"

// NewClientConfig returns a new config for TLS connections to host. If
// tlsCustomCertFile is not empty, the config trusts the certificate in this
// file instead of the root certificates of the system.
func NewClientConfig(host string, tlsCustomCertFile string, tlsKeyLog bool, http3 bool) (*tls.Config, error) {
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
	tlsConfig.NextProtos = nextProtos(http3)
	tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	return tlsConfig, nil
}

// openTLSKeyLogFile opens the file for the TLS key log. The program removes
// this file when it exits.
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
		_ = file.Close()
		err := os.Remove(tlsKeyLogFilepath)
		if err != nil {
			log.WarnWithError("fail to remove the file", err, "path", tlsKeyLogFilepath)
		}
	})
	return file, nil
}

func ServerConfig(host string, tlsCertKeyPair *conf.TLSCertKeyPair, http3 bool) (*tls.Config, error) {
	tlsServerConfigMapMutex.Lock()
	defer tlsServerConfigMapMutex.Unlock()

	tlsConfig, ok := tlsServerConfigMap[tlsServerConfigKey{host, http3}]
	if ok {
		return tlsConfig, nil
	}

	if tlsCertKeyPair == nil {
		// Use context.Background(), so that different server types can use the
		// same tls.Config. If the config used the context of one server, that
		// server could cancel the context. This would stop the config for the
		// other servers too.
		tlsConfig = newAutoCertConfig(context.Background(), host)
	} else {
		cert, err := tls.LoadX509KeyPair(tlsCertKeyPair.CertFile, tlsCertKeyPair.KeyFile)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	}
	tlsH3Config := tlsConfig.Clone()
	tlsH3Config.NextProtos = nextProtos(true)
	tlsConfig.NextProtos = nextProtos(false)
	if tlsCertKeyPair == nil {
		// autocert tries the tls-alpn-01 challenge first. The connections of
		// this challenge offer only this protocol, so their handshakes fail
		// without it.
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, acme.ALPNProto)
	}
	tlsServerConfigMap[tlsServerConfigKey{host, false}] = tlsConfig
	tlsServerConfigMap[tlsServerConfigKey{host, true}] = tlsH3Config
	return tlsServerConfigMap[tlsServerConfigKey{host, http3}], nil
}

// nextProtos returns a new slice of the ALPN protocols for HTTP/3, or for
// HTTP/2 with an HTTP/1.1 fallback.
func nextProtos(http3 bool) []string {
	if http3 {
		return []string{"h3"}
	}
	return []string{"h2", "http/1.1"}
}

func newAutoCertConfig(ctx context.Context, host string) *tls.Config {
	certManager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache("certs"),
		HostPolicy: autocert.HostWhitelist(host),
	}
	go func() {
		err := netutil.ListenUnencryptedHTTPAndServe(ctx, ":80", certManager.HTTPHandler(nil))
		if err != nil {
			log.Fatal("fail to start a HTTP server for automatic renewing certificate", err)
		}
	}()
	return &tls.Config{GetCertificate: certManager.GetCertificate}
}
