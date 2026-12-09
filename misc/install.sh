#!/bin/bash

set -e
trap "exit" INT

if [[ "$OSTYPE" != "linux-gnu"* ]]; then
  echo "This script supports only Linux, not $OSTYPE."
  exit 1
fi
case $(uname -m) in
x86_64) arch="amd64" ;;
aarch64) arch="arm64" ;;
*)
  echo "This script supports only x86_64 and aarch64 CPUs, not $(uname -m)."
  exit 1
  ;;
esac

sudo=""
if [[ $EUID != 0 ]]; then
  sudo="sudo"
fi

function fetch() {
  if command -v curl >/dev/null; then
    curl -fsSL "$1"
  else
    wget -qO- "$1"
  fi
}

function download() {
  if command -v curl >/dev/null; then
    curl -fOL# "$1"
  else
    wget -N --no-verbose --show-progress "$1"
  fi
}

function ask() {
  local answer
  read -r -p "$1 [y/N] " answer
  [[ ${answer,,} =~ ^(y|yes)$ ]]
}

# Write the systemd unit file for $1 (client or server). Then show the file.
function install_system_unit() {
  local extra_lines=$2
  echo "'/etc/systemd/system/hg-$1.service'"
  $sudo tee "/etc/systemd/system/hg-$1.service" <<END
[Unit]
Description=Heteroglossia(hg) ${1^}
Wants=network-online.target
After=network.target network-online.target

[Service]
User=$(whoami)
${extra_lines}ExecStart="$PWD/hg" "$PWD/$1.conf.json"

[Install]
WantedBy=multi-user.target
END
  echo
}

mkdir -p hg
cd hg

release_url="https://github.com/floating-cat/heteroglossia/releases"
version=$(fetch https://api.github.com/repos/floating-cat/heteroglossia/releases/latest | grep '"tag_name":' | cut -d'"' -f4)
archive="heteroglossia_${version#v}_linux_${arch}.tar.gz"
echo "The script downloads heteroglossia (hg) ${version#v}, the latest release..."
download "$release_url/download/$version/$archive"
download "$release_url/download/$version/sha256sums.txt"
sha256sum --ignore-missing -c sha256sums.txt
tar -xzf "$archive"
rm sha256sums.txt "$archive"

if ask "Do you want to download the domain and IP set rules database file?"; then
  rules_url="https://github.com/floating-cat/domain-ip-set-rules/raw/release/domain-ip-set-rules.db"
  echo "The script downloads the domain and IP set rules database file 'domain-ip-set-rules.db'..."
  download "$rules_url"
  download "$rules_url.sha256sum"
  sha256sum -c domain-ip-set-rules.db.sha256sum
  rm domain-ip-set-rules.db.sha256sum
fi

if ask "Do you want to generate example client and server config files?"; then
  read -r -p "Enter the domain of the server [example.com]: " domain
  domain=${domain:-example.com}
  auto_update="false"
  echo "A newer hg version might have breaking changes or bugs."
  if ask "Do you want to enable the auto-update of the hg binary in the config files?"; then
    auto_update="true"
  fi
  password=$(openssl rand -hex 16)
  tcp_port=$(shuf -i 10000-65535 -n 1)
  mkdir -p site
  if [[ ! -e site/index.html ]]; then
    cat <<END >site/index.html
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Welcome!</title>
</head>
<body>
</body>
</html>
END
  fi
  echo "The script wrote example client and server config files."
  echo "'$PWD/client.conf.json'"
  tee client.conf.json <<END
{
  "inbounds" : {
    "http-socks" : {
      "listen-host" : "127.0.0.1",
      "port" : 1080
    }
  },
  "outbounds" : {
    "node1" : {
      "host" : "$domain",
      "password" : "$password",
      "tcp-port" : $tcp_port
    }
  },
  "misc" : {
    "hg-binary-auto-update" : $auto_update,
    "verbose-log": true
  }
}
END
  echo
  echo "'$PWD/server.conf.json'"
  tee server.conf.json <<END
{
  "inbounds" : {
    "hg" : {
      "host" : "$domain",
      "password" : "$password",
      "tcp-port" : $tcp_port,
      "tls-bad-auth-fallback-site-dir" : "site"
    }
  },
  "misc" : {
    "hg-binary-auto-update" : $auto_update,
    "verbose-log": true
  }
}
END
  echo
fi

if [[ -d /run/systemd/system ]] && ask "Do you want to install the systemd unit files for the client and the server in '/etc/systemd/system/'?"; then
  install_system_unit server $'AmbientCapabilities=CAP_NET_BIND_SERVICE\n'
  install_system_unit client ""
  $sudo systemctl daemon-reload

  cat <<'END' >./remove-client-server-systemd-services.sh
#!/bin/bash

set -e

sudo=""
if [[ $EUID != 0 ]]; then
  sudo="sudo"
fi

echo "The script removes hg-server.service and hg-client.service from '/etc/systemd/system/'..."
$sudo systemctl disable --now hg-client.service hg-server.service || true
$sudo rm -f /etc/systemd/system/{hg-client,hg-server}.service
$sudo systemctl daemon-reload
echo "Success!"
END
  chmod +x ./remove-client-server-systemd-services.sh
fi

echo "Success!"
