#!/bin/bash

set -e
trap "exit" INT

if [[ "$OSTYPE" != "linux-gnu"* ]]; then
  echo "Unsupported OS"
  exit 1
fi
case $(uname -m) in
x86_64) arch="amd64" ;;
aarch64) arch="arm64" ;;
*)
  echo "Unsupported CPU architecture $(uname -m)"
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

# Write the systemd unit file for $1 (client or server), and show it.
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
echo "Downloading the latest release version ${version#v} of heteroglossia(hg)..."
download "$release_url/download/$version/$archive"
download "$release_url/download/$version/sha256sums.txt"
sha256sum --ignore-missing -c sha256sums.txt
tar -xzf "$archive"
rm sha256sums.txt "$archive"

if ask "Do you want to download the rules' file?"; then
  rules_url="https://github.com/floating-cat/domain-ip-set-rules/raw/release/domain-ip-set-rules.db"
  echo "Downloading the domain and IP set rules' file 'domain-ip-set-rules.db'..."
  download "$rules_url"
  download "$rules_url.sha256sum"
  sha256sum -c domain-ip-set-rules.db.sha256sum
  rm domain-ip-set-rules.db.sha256sum
fi

if ask "Do you want to generate client & server's example configuration files?"; then
  read -r -p "Please enter your server's domain [example.com]: " domain
  domain=${domain:-example.com}
  auto_update="false"
  if ask "Do you want to enable the auto-update for the heteroglossia(hg) binary file in the configuration files though it might cause some problems if there are some breaking changes or bugs in a newer version?"; then
    auto_update="true"
  fi
  password=$(openssl rand -hex 16)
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
  echo "An example of client & server config files are generated."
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
      "password" : "$password"
    }
  },
  "misc" : {
    "hg-binary-auto-update" : $auto_update
  }
}
END
  echo
  echo "'$PWD/server.conf.json'"
  tee server.conf.json <<END
{
  "inbounds" : {
    "hg" : {
      "listen-host" : "0.0.0.0",
      "host" : "$domain",
      "password" : "$password",
      "tls-bad-auth-fallback-site-dir" : "site"
    }
  },
  "misc" : {
    "hg-binary-auto-update" : $auto_update
  }
}
END
  echo
fi

if [[ -d /run/systemd/system ]] && ask "Do you want to install client & server's systemd files into '/etc/systemd/system/'?"; then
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

echo "Removing hg-server.service & hg-client.service from '/etc/systemd/system/'..."
$sudo systemctl disable --now hg-client.service hg-server.service || true
$sudo rm -f /etc/systemd/system/{hg-client,hg-server}.service
$sudo systemctl daemon-reload
echo "Success!"
END
  chmod +x ./remove-client-server-systemd-services.sh
fi

echo "Success!"
