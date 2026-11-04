package tlsutil

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path"
	"slices"
	"sync"
	"time"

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

func tlsConfigWithAutomatedCertificate(ctx context.Context, host string) *tls.Config {
	certManager := autocert.Manager{
		Prompt:      autocert.AcceptTOS,
		Cache:       autocert.DirCache("certs"),
		HostPolicy:  autocert.HostWhitelist(host),
		RenewBefore: 10 * 24 * time.Hour,
	}
	go func() {
		err := netutil.ListenUnencryptedHTTPAndServe(ctx, ":80", certManager.HTTPHandler(nil))
		if err != nil {
			log.Fatal("fail to start a HTTP server for automatic renewing certificate", err)
		}
	}()
	return &tls.Config{GetCertificate: certManager.GetCertificate}
}
