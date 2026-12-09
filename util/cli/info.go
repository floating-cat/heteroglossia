package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"text/tabwriter"

	"github.com/floating-cat/heteroglossia/conf"
	"github.com/floating-cat/heteroglossia/transport/np_carrier"
	"github.com/floating-cat/heteroglossia/transport/sq_carrier"
	"github.com/floating-cat/heteroglossia/transport/ss_carrier"
	"github.com/floating-cat/heteroglossia/transport/tr_carrier"
	"github.com/floating-cat/heteroglossia/util/passwordutil"
)

// protocolInfo is the data that a client needs to connect to one protocol of an
// inbound or outbound.
type protocolInfo struct {
	protocol string
	// network is TCP, UDP, TLS (over TCP), or QUIC (over UDP).
	network string
	port    uint16
	// username is "" if the username is empty. It is "-" if this protocol does
	// not require a username.
	username string
	password string
}

// PrintInfo prints the connection info in config, which was parsed from
// configFile. The output contains:
//   - a description of the output
//   - the protocols, ports, and credentials of the inbounds and outbounds, so
//     that other clients can use them to connect
//   - the profiling port, if profiling is enabled
func PrintInfo(w io.Writer, configFile string, config *conf.Config) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	printParagraph(tw, fmt.Sprintf("The %v file contains the connection information below.", configFile))
	if config.Inbounds.Hg != nil || len(config.Outbounds) != 0 {
		printParagraph(tw, "This app derives a different password for each of Shadowsocks, Trojan, NaiveProxy, "+
			`and SunnyQUIC from the "password" field.`,
			"Use the passwords below to configure other clients.")
	}

	_, _ = fmt.Fprintln(tw, "\nInbounds:")
	httpSOCKS := config.Inbounds.HTTPSOCKS
	hg := config.Inbounds.Hg
	// In inbounds, only hg has a "host" field, and only HTTP/SOCKS can be the
	// system proxy. Thus, the inbounds header shows the HOST column only with
	// hg. It shows the SYSTEM PROXY column only with HTTP/SOCKS.
	inboundColumns := extraColumns{host: hg != nil, listenHost: true, systemProxy: httpSOCKS != nil}
	printInfoHeader(tw, inboundColumns)
	if httpSOCKS != nil {
		systemProxy := "off"
		if httpSOCKS.SystemProxy {
			systemProxy = "on"
		}
		// The LISTEN HOST column shows "*" if the inbound listens on all
		// interfaces.
		printInfoRows(tw, inboundColumns, "http-socks", "-", cmp.Or(httpSOCKS.ListenHost, "*"),
			[]protocolInfo{{"HTTP/SOCKS", "TCP", httpSOCKS.Port, httpSOCKS.Username, httpSOCKS.Password}},
			systemProxy)
	}
	if hg != nil {
		printInfoRows(tw, inboundColumns, "hg", hg.Host, cmp.Or(hg.ListenHost, "*"),
			carrierInfos(hg.Password, hg.TCPPort, hg.TLSPort, hg.QUICPort),
			"-")
	}

	if len(config.Outbounds) != 0 {
		_, _ = fmt.Fprintln(tw, "\nOutbounds:")
		outboundColumns := extraColumns{host: true}
		printInfoHeader(tw, outboundColumns)
		for _, name := range slices.Sorted(maps.Keys(config.Outbounds)) {
			node := config.Outbounds[name]
			printInfoRows(tw, outboundColumns, name, node.Host, "",
				carrierInfos(node.Password, node.TCPPort, node.TLSPort, node.QUICPort),
				"")
		}
	}

	if config.Misc.Profiling {
		_, _ = fmt.Fprintln(tw, "\nMisc:")
		_, _ = fmt.Fprintf(tw, "  profiling-port\t%v\n", config.Misc.ProfilingPort)
	}
	_ = tw.Flush()
}

type extraColumns struct {
	host        bool
	listenHost  bool
	systemProxy bool
}

func printInfoHeader(w io.Writer, columns extraColumns) {
	header := "  NAME"
	if columns.host {
		header += "\tHOST"
	}
	if columns.listenHost {
		header += "\tLISTEN HOST"
	}
	header += "\tPROTOCOL\tNETWORK\tPORT\tUSERNAME\tPASSWORD"
	if columns.systemProxy {
		header += "\tSYSTEM PROXY"
	}
	_, _ = fmt.Fprintln(w, header)
}

// printInfoRows prints a row for each item in infos. It prints name, host, and
// listenHost only on the first row, because these values are the same for all
// rows. It prints only the columns in columns, so that the rows match the
// header that printInfoHeader prints with the same columns.
func printInfoRows(w io.Writer, columns extraColumns, name, host, listenHost string,
	infos []protocolInfo, systemProxy string) {
	for i, info := range infos {
		if i > 0 {
			name, host, listenHost = "", "", ""
		}
		_, _ = fmt.Fprintf(w, "  %v", name)
		if columns.host {
			_, _ = fmt.Fprintf(w, "\t%v", host)
		}
		if columns.listenHost {
			_, _ = fmt.Fprintf(w, "\t%v", listenHost)
		}
		_, _ = fmt.Fprintf(w, "\t%v\t%v\t%v\t%v\t%v",
			info.protocol, info.network, info.port, info.username, info.password)
		if columns.systemProxy {
			_, _ = fmt.Fprintf(w, "\t%v", systemProxy)
		}
		_, _ = fmt.Fprintln(w)
	}
}

// carrierInfos returns the info of each carrier protocol that an hg server with
// these settings accepts. The server accepts Shadowsocks only if tcpPort is
// set.
func carrierInfos(password *conf.Password, tcpPort *uint16, tlsPort, quicPort uint16) []protocolInfo {
	var infos []protocolInfo
	if tcpPort != nil {
		infos = append(infos, protocolInfo{
			"Shadowsocks (" + ss_carrier.Method + ")", "TCP", *tcpPort, "-", ss_carrier.AuthPassword(password),
		})
	}
	return append(infos,
		protocolInfo{"Trojan", "TLS (over TCP)", tlsPort, "-", tr_carrier.AuthPassword(password)},
		protocolInfo{"NaiveProxy (HTTP/2)", "TLS (over TCP)", tlsPort, passwordutil.DefaultUsername, np_carrier.AuthPassword(password)},
		protocolInfo{"SunnyQUIC", "QUIC (over UDP)", quicPort, passwordutil.DefaultUsername, sq_carrier.AuthPassword(password)},
	)
}
