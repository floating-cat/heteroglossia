package cli

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/util/netutil"
)

// PrintPeerTemplates prints config templates for the other end of each
// connection in config. configFile is the file that config comes from. The
// output contains:
//   - an intro that tells if configFile can be a client config, a server
//     config, or both, and which templates come after it
//   - a client template that connects to the hg inbound, and then the
//     instructions for it, if config has an hg inbound
//   - a server template for each outbound, and then the instructions for it,
//     if config has outbounds
//
// Each template copies the host, the password, the ports, and the name of the
// TLS certificate file from config. Thus, the two ends of the connection match.
func PrintPeerTemplates(w io.Writer, configFile string, config *conf.Config) {
	hg := config.Inbounds.Hg
	// conf.Parse accepts a config that has only the HTTP/SOCKS inbound and no
	// outbounds.
	if hg == nil && len(config.Outbounds) == 0 {
		printParagraph(w, `The config has no "hg" inbound and no outbound servers.`,
			"Thus, no peer config templates are available.")
		return
	}

	printTemplateIntro(w, configFile, hg != nil, len(config.Outbounds))
	if hg != nil {
		printClientTemplate(w, hg)
	}
	printServerTemplates(w, config.Outbounds)
}

// printTemplateIntro prints the intro before all the templates.
func printTemplateIntro(w io.Writer, configFile string, hasHg bool, outboundCount int) {
	var sentences []string
	switch {
	case hasHg && outboundCount != 0:
		sentences = append(sentences, configFile+" can be a client config and a server config at the same time.")
	case hasHg:
		sentences = append(sentences, configFile+" can be a server config.")
	default:
		sentences = append(sentences, configFile+" can be a client config.")
	}
	if hasHg {
		sentences = append(sentences, "Use the client config template below on the client.")
	}

	switch {
	case outboundCount == 0:
	case hasHg && outboundCount == 1:
		sentences = append(sentences, "The config also has an outbound server. Its server config template "+
			"is after the client template.")
	case hasHg:
		sentences = append(sentences, fmt.Sprintf("The config also has %v outbound servers. Each one has its "+
			"own server config template after the client template.", outboundCount))
	case outboundCount == 1:
		sentences = append(sentences, "Use the server config template below on the server.")
	default:
		sentences = append(sentences, fmt.Sprintf("The config has %v outbound servers. Each one has its own "+
			"server config template below.", outboundCount))
	}
	printParagraph(w, sentences...)
}

// printClientTemplate prints the template of a client that connects to the
// server of the hg inbound. Then it prints the instructions for the transport
// and the TLS certificate file.
func printClientTemplate(w io.Writer, hg *conf.Hg) {
	printTemplate(w, "Client Config Template", newClientTemplate(hg))

	var transports []string
	for _, transport := range conf.TCPTransports {
		// The server accepts Shadowsocks only if it has a TCP port.
		if transport.Name == conf.ShadowsocksTransport && hg.TCPPort == nil {
			continue
		}
		transports = append(transports, strconv.Quote(string(transport.Name)))
	}
	// TCPTransports has more than one transport after Shadowsocks. Thus, the
	// list has at least two items.
	last := len(transports) - 1
	sentences := []string{fmt.Sprintf(`Replace %q in "routing.transport.tcp" with %v, or %v.`,
		protocolPlaceholder, strings.Join(transports[:last], ", "), transports[last])}
	if hg.TLSCertKeyPair != nil {
		sentences = append(sentences, fmt.Sprintf(
			"On the client, put the certificate file %q next to the client config file.",
			peerFileName(hg.TLSCertKeyPair.CertFile)))
	}
	printParagraph(w, sentences...)
}

// printServerTemplates prints, for each outbound in outbounds, the template of
// a server and then the instructions for its TLS files and its fallback site.
func printServerTemplates(w io.Writer, outbounds map[string]*conf.ProxyNode) {
	siteInstructions := fmt.Sprintf(`Create a %q directory. In it, create an "index.html" file with any HTML content.`,
		fallbackSiteDir)
	for _, name := range slices.Sorted(maps.Keys(outbounds)) {
		node := outbounds[name]
		printTemplate(w, name+" Server Config Template", newServerTemplate(node))

		var sentences []string
		files := fmt.Sprintf("the %q directory", fallbackSiteDir)
		if node.TLSCustomCertFile != "" {
			certName := peerFileName(node.TLSCustomCertFile)
			sentences = append(sentences, fmt.Sprintf(
				`Replace %q in "tls-cert-key-pair" with the filename of the private key for %q.`,
				tlsKeyFilePlaceholder, certName))
			files = fmt.Sprintf("the certificate file %q, its key file, and %v", certName, files)
		}
		sentences = append(sentences, siteInstructions,
			fmt.Sprintf("On the %v server, put %v next to the server config file.", name, files))
		printParagraph(w, sentences...)
	}
}

// printTemplate prints a blank line before and after template, because a
// paragraph always comes before and after it.
func printTemplate(w io.Writer, title string, template *conf.Config) {
	bs, err := json.Marshal(template, jsontext.WithIndent("  "))
	if err != nil {
		// The templates contain only structs, pointers, maps, numbers, booleans,
		// and strings in valid UTF-8. Marshal does not fail for these values.
		panic(err)
	}
	_, _ = fmt.Fprintf(w, "\n--- %v ---\n%s\n\n", title, bs)
}

const clientOutboundName = "node1"

// newClientTemplate returns a client config that sends all traffic to the
// server of the hg inbound.
func newClientTemplate(hg *conf.Hg) *conf.Config {
	proxyNode := &conf.ProxyNode{
		Host:     hg.Host,
		Password: hg.Password,
		TCPPort:  hg.TCPPort,
		TLSPort:  omitDefaultPort(hg.TLSPort, conf.DefaultTLSPort),
		QUICPort: omitDefaultPort(hg.QUICPort, conf.DefaultQUICPort),
	}
	if hg.TLSCertKeyPair != nil {
		proxyNode.TLSCustomCertFile = peerFileName(hg.TLSCertKeyPair.CertFile)
	}
	return &conf.Config{
		Inbounds: conf.Inbounds{HTTPSOCKS: &conf.HTTPSOCKS{
			ListenHost: netutil.IPv4Localhost,
			Port:       conf.DefaultHTTPSOCKSPort,
		}},
		Outbounds: map[string]*conf.ProxyNode{clientOutboundName: proxyNode},
		Routing: &conf.Routing{
			Transport: conf.Transport{TCP: protocolPlaceholder},
			Final:     clientOutboundName,
		},
		Misc: newMiscTemplate(),
	}
}

// newServerTemplate returns an hg server config that accepts the connections to
// node.
func newServerTemplate(node *conf.ProxyNode) *conf.Config {
	hg := &conf.Hg{
		Host:                      node.Host,
		Password:                  node.Password,
		TCPPort:                   node.TCPPort,
		TLSPort:                   omitDefaultPort(node.TLSPort, conf.DefaultTLSPort),
		TLSBadAuthFallbackSiteDir: fallbackSiteDir,
		QUICPort:                  omitDefaultPort(node.QUICPort, conf.DefaultQUICPort),
	}
	if node.TLSCustomCertFile != "" {
		hg.TLSCertKeyPair = &conf.TLSCertKeyPair{
			CertFile: peerFileName(node.TLSCustomCertFile),
			KeyFile:  tlsKeyFilePlaceholder,
		}
	}
	return &conf.Config{
		Inbounds: conf.Inbounds{Hg: hg},
		Misc:     newMiscTemplate(),
	}
}

// newMiscTemplate returns the misc settings with their default values.
func newMiscTemplate() conf.Misc {
	return conf.Misc{ProfilingPort: conf.DefaultProfilingPort}
}

// omitDefaultPort returns port, or 0 if port is defaultPort. The TLS and QUIC
// port fields of conf have the "omitzero" option. Thus, the JSON output of a
// template does not contain a port of 0, and conf.Parse uses the default port.
func omitDefaultPort(port, defaultPort uint16) uint16 {
	if port == defaultPort {
		return 0
	}
	return port
}

// peerFileName returns the name of the file at path without its directory. The
// instructions tell the user to put each file next to the config file of the
// other end. This works because hg resolves a relative path from the directory
// of its config file.
func peerFileName(path string) string {
	return filepath.Base(path)
}

const (
	// protocolPlaceholder is the "routing.transport.tcp" value of the client
	// template. The server accepts more than one protocol, so the user must select
	// one.
	protocolPlaceholder conf.TCPTransport = "<protocol>"

	// fallbackSiteDir is the "tls-bad-auth-fallback-site-dir" value of the server
	// template. A relative path is from the directory of the server config file.
	fallbackSiteDir = "site"

	// tlsKeyFilePlaceholder is the name of the TLS key file in the server template.
	// The client config does not contain this name, so the user must replace it.
	tlsKeyFilePlaceholder = "<tls_key_file.pem>"
)
