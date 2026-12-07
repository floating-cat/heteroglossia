package proxy

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/floating-cat/heteroglossia/transport"
	"github.com/floating-cat/heteroglossia/util/log"
	"github.com/floating-cat/heteroglossia/util/netutil"
	"github.com/floating-cat/heteroglossia/util/strutil"
)

func setLinuxSystemProxy(host string, port uint16, userPassword *transport.UserPassword) (unsetProxy func()) {
	gnomeHost, portStr := gvariantString(host), strutil.Uint16ToA(port)
	err := runAll(
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "host", gnomeHost),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "port", portStr),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "authentication-user", gvariantString(userPassword.Username)),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "authentication-password", gvariantString(userPassword.Password)),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "use-authentication", strconv.FormatBool(!userPassword.IsEmpty())),
		gnomeProxySettingCmd("org.gnome.system.proxy.https", "host", gnomeHost),
		gnomeProxySettingCmd("org.gnome.system.proxy.https", "port", portStr),
		gnomeProxySettingCmd("org.gnome.system.proxy.socks", "host", gnomeHost),
		gnomeProxySettingCmd("org.gnome.system.proxy.socks", "port", portStr),
		gnomeProxySettingCmd("org.gnome.system.proxy", "mode", "'manual'"),
	)
	if err != nil {
		log.WarnWithError("fail to set the Gnome's system proxy", err)
	}

	kdeProxyHostWithPort := netutil.JoinHostPort(host, port)
	if !userPassword.IsEmpty() {
		// Because of a KDE bug, KDE cannot set a URL that contains both
		// authentication info and an IPv6 address (for example,
		// http://username:password@[::1]:1080).
		kdeProxyHostWithPort = url.UserPassword(userPassword.Username, userPassword.Password).String() + "@" + kdeProxyHostWithPort
	}
	err = runAll(
		kdeProxySettingCmd("ProxyType", "1"),
		kdeProxySettingCmd("httpProxy", "http://"+kdeProxyHostWithPort),
		kdeProxySettingCmd("httpsProxy", "http://"+kdeProxyHostWithPort),
		kdeProxySettingCmd("socksProxy", "socks://"+kdeProxyHostWithPort),
	)
	if err != nil {
		log.WarnWithError("fail to set the KDE Plasma 6's system proxy", err)
	}
	return unsetLinuxSystemProxy
}

func unsetLinuxSystemProxy() {
	log.Info("unsetting the system proxy")
	err := runAll(
		gnomeProxySettingCmd("org.gnome.system.proxy", "mode", "'none'"),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "host", "''"),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "port", "0"),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "use-authentication", "false"),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "authentication-user", "''"),
		gnomeProxySettingCmd("org.gnome.system.proxy.http", "authentication-password", "''"),
		gnomeProxySettingCmd("org.gnome.system.proxy.https", "host", "''"),
		gnomeProxySettingCmd("org.gnome.system.proxy.https", "port", "0"),
		gnomeProxySettingCmd("org.gnome.system.proxy.socks", "host", "''"),
		gnomeProxySettingCmd("org.gnome.system.proxy.socks", "port", "0"),
	)
	if err != nil {
		log.WarnWithError("fail to unset the Gnome's system proxy when shutdown", err)
	}

	err = runAll(
		kdeProxySettingCmd("ProxyType", "0"),
		kdeProxySettingCmd("httpProxy", ""),
		kdeProxySettingCmd("httpsProxy", ""),
		kdeProxySettingCmd("socksProxy", ""),
	)
	if err != nil {
		log.WarnWithError("fail to unset the KDE Plasma 6's system proxy when shutdown", err)
	}
}

func gnomeProxySettingCmd(schema, key, value string) []string {
	return []string{"gsettings", "set", schema, key, value}
}

// gvariantString quotes s as a string in the GVariant text format, so that
// gsettings does not parse or reject values that contain quotes or backslashes.
// https://docs.gtk.org/glib/gvariant-text-format.html#strings
func gvariantString(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func kdeProxySettingCmd(key, value string) []string {
	return []string{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, value}
}
