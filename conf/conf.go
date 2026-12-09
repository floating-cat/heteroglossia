package conf

import (
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strings"

	libRule "github.com/floating-cat/heteroglossia/conf/rule"
	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/errors"
)

// Config is the hg config. The "omitzero" options do not change how Parse reads
// a config. They remove the fields that are not set from the JSON output, for
// example, from the config templates that util/cli prints.
type Config struct {
	Inbounds  Inbounds              `json:"inbounds"`
	Outbounds map[string]*ProxyNode `json:"outbounds,omitzero"`
	Routing   *Routing              `json:"routing,omitzero"`
	Misc      Misc                  `json:"misc"`
}

type Inbounds struct {
	HTTPSOCKS *HTTPSOCKS `json:"http-socks,omitzero"`
	Hg        *Hg        `json:"hg,omitzero"`
}

type HTTPSOCKS struct {
	ListenHost  string `json:"listen-host"`
	Port        uint16 `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	SystemProxy bool   `json:"system-proxy"`
}

func (httpSOCKS *HTTPSOCKS) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	// The alias type has no UnmarshalJSONFrom method, so UnmarshalDecode does
	// not call this method again.
	// https://stackoverflow.com/a/41102996
	type HTTPSOCKSAlias HTTPSOCKS
	httpSOCKSAlias := (*HTTPSOCKSAlias)(httpSOCKS)
	httpSOCKSAlias.Port = DefaultHTTPSOCKSPort
	return json.UnmarshalDecode(dec, httpSOCKSAlias)
}

func (httpSOCKS *HTTPSOCKS) ToUserPassword() *transport.UserPassword {
	return &transport.UserPassword{Username: httpSOCKS.Username, Password: httpSOCKS.Password}
}

type Hg struct {
	ListenHost                string          `json:"listen-host,omitzero"`
	Host                      string          `json:"host"`
	Password                  *Password       `json:"password"`
	TCPPort                   *uint16         `json:"tcp-port,omitzero"`
	TLSPort                   uint16          `json:"tls-port,omitzero"`
	TLSCertKeyPair            *TLSCertKeyPair `json:"tls-cert-key-pair,omitzero"`
	TLSBadAuthFallbackSiteDir string          `json:"tls-bad-auth-fallback-site-dir"`
	QUICPort                  uint16          `json:"quic-port,omitzero"`
}

func (hg *Hg) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type HgAlias Hg
	hgAlias := (*HgAlias)(hg)
	hgAlias.TLSPort = DefaultTLSPort
	hgAlias.QUICPort = DefaultQUICPort
	return json.UnmarshalDecode(dec, hgAlias)
}

type ProxyNode struct {
	Host              string    `json:"host"`
	Password          *Password `json:"password"`
	TCPPort           *uint16   `json:"tcp-port,omitzero"`
	TLSPort           uint16    `json:"tls-port,omitzero"`
	TLSCustomCertFile string    `json:"tls-cert,omitzero"`
	QUICPort          uint16    `json:"quic-port,omitzero"`
}

type Password [16]byte

func (pw *Password) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var pwStr string
	err := json.UnmarshalDecode(dec, &pwStr)
	if err != nil {
		return errors.New(`fail to parse the "password" field`, err)
	}

	bs, err := hex.DecodeString(pwStr)
	if err != nil || len(bs) != 16 {
		return errors.New("the password must be 32 hex characters in length", err)
	}
	*pw = [16]byte(bs)

	return nil
}

// MarshalJSONTo writes the password as 32 hex characters, which is the format
// that UnmarshalJSONFrom reads.
func (pw *Password) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.String(hex.EncodeToString(pw[:])))
}

func (node *ProxyNode) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type ProxyNodeAlias ProxyNode
	proxyNodeAlias := (*ProxyNodeAlias)(node)
	proxyNodeAlias.TLSPort = DefaultTLSPort
	proxyNodeAlias.QUICPort = DefaultQUICPort
	return json.UnmarshalDecode(dec, proxyNodeAlias)
}

type Routing struct {
	Transport Transport `json:"transport"`
	Rules     Rules     `json:"rules,omitzero"`
	Final     string    `json:"final"`
}

type Transport struct {
	TCP TCPTransport `json:"tcp"`
	// hg does not use UDP yet. A later version will support it.
	UDP string `json:"udp,omitzero"`
}

type TCPTransport string

func (t *Transport) Protocol() string {
	switch t.TCP {
	case ShadowsocksTransport, ShadowsocksTransportAlias:
		return "Shadowsocks"
	case TrojanTransport, TrojanTransportAlias:
		return "Trojan"
	case NaiveProxyTransport, NaiveProxyTransportAlias:
		return "NaiveProxy"
	case SunnyQUICTransport, SunnyQUICTransportAlias:
		return "SunnyQUIC"
	default:
		panic("unreachable code line")
	}
}

type Rules []Rule

type Rule struct {
	Matcher *libRule.Matcher `json:"match"`
	Policy  string           `json:"policy"`
}

type Misc struct {
	HgBinaryAutoUpdate  bool   `json:"hg-binary-auto-update"`
	RulesFileAutoUpdate bool   `json:"rules-file-auto-update"`
	TLSKeyLog           bool   `json:"tls-key-log,omitzero"`
	VerboseLog          bool   `json:"verbose-log"`
	Profiling           bool   `json:"profiling"`
	ProfilingPort       uint16 `json:"profiling-port"`
}

func (misc *Misc) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type MiscAlias Misc
	miscAlias := (*MiscAlias)(misc)
	miscAlias.ProfilingPort = DefaultProfilingPort
	return json.UnmarshalDecode(dec, miscAlias)
}

type TLSCertKeyPair struct {
	CertFile string
	KeyFile  string
}

func (pair *TLSCertKeyPair) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var certKeyStr string
	err := json.UnmarshalDecode(dec, &certKeyStr)
	if err != nil {
		return errors.New(`fail to parse the "tls-cert-key-pair" field`, err)
	}

	certKeyPairs := strings.Fields(certKeyStr)
	if len(certKeyPairs) != 2 {
		return errors.New("the certificate and key file's paths must be separated by whitespace, " +
			`e.g., "tls-cert-key-pair" = "tls_cert.pem tls_key.pem"`)
	}
	pair.CertFile = certKeyPairs[0]
	pair.KeyFile = certKeyPairs[1]
	return nil
}

// MarshalJSONTo writes the two file paths separated by a space, which is the
// format that UnmarshalJSONFrom reads.
func (pair *TLSCertKeyPair) MarshalJSONTo(enc *jsontext.Encoder) error {
	return enc.WriteToken(jsontext.String(pair.CertFile + " " + pair.KeyFile))
}

func (rules Rules) setupRulesData(ruleDBFilePath string) error {
	store := libRule.NewDomainIPSetRulesQueryStore(ruleDBFilePath)
	defer store.Close()

	for i, rule := range rules {
		err := rule.Matcher.SetupRulesData(store)
		if err != nil {
			return errors.Newf("'rules.[%v]': %v", i+1, err)
		}
	}
	return nil
}

func (rules Rules) CopyWithNewRulesData(ruleDBFilePath string) (Rules, error) {
	newRules := slices.Clone(rules)
	for i := range newRules {
		newRules[i].Matcher = newRules[i].Matcher.CopyWithBakedRulesOnly()
	}

	err := newRules.setupRulesData(ruleDBFilePath)
	if err != nil {
		return nil, err
	}
	return newRules, nil
}

const (
	DefaultHTTPSOCKSPort = 1080
	DefaultTLSPort       = 443
	DefaultQUICPort      = 443
	DefaultProfilingPort = 6060

	ShadowsocksTransport      TCPTransport = "shadowsocks"
	ShadowsocksTransportAlias TCPTransport = "ss"
	TrojanTransport           TCPTransport = "trojan"
	TrojanTransportAlias      TCPTransport = "tr"
	NaiveProxyTransport       TCPTransport = "naiveproxy"
	NaiveProxyTransportAlias  TCPTransport = "np"
	SunnyQUICTransport        TCPTransport = "sunnyquic"
	SunnyQUICTransportAlias   TCPTransport = "sq"

	DirectPolicy = "direct"
	FinalPolicy  = "final"
	RejectPolicy = "reject"
)

// TCPTransports contains each TCP transport with its alias. The validator
// accepts only the names in this list. Thus, each transport that a config can
// use is in this list, and code that reads this list cannot forget one.
var TCPTransports = []struct{ Name, Alias TCPTransport }{
	{ShadowsocksTransport, ShadowsocksTransportAlias},
	{TrojanTransport, TrojanTransportAlias},
	{NaiveProxyTransport, NaiveProxyTransportAlias},
	{SunnyQUICTransport, SunnyQUICTransportAlias},
}
