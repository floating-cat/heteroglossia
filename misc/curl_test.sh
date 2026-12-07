#!/bin/bash

set -e
trap "exit" INT

cd "$(dirname "$(dirname "$(realpath "$0")")")"

readonly client_http_socks_port=51080
readonly server_tls_port=51082

# Do not connect to the port to check it. hg logs an error for each connection
# that closes before it sends a request or completes the TLS handshake.
function is_listening() {
  if command -v ss >/dev/null; then
    [[ -n $(ss -Hltn "sport = :$1") ]]
  else
    lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null
  fi
}

# If another hg instance uses the ports, the new instances cannot start
for port in "$client_http_socks_port" "$server_tls_port"; do
  if is_listening "$port"; then
    echo "Client/server port $port is already in use"
    exit 1
  fi
done

# Build first, because a kill of "go run" does not stop its child process.
# Build in the project folder, because /tmp can have the noexec mount option.
hg=$(mktemp -p . .hg_test.XXXXXX)
trap 'rm -f "$hg"; kill $(jobs -p) 2>/dev/null' EXIT
go build -o "$hg" .
"$hg" -db domain-ip-set-rules-sample.db server_example.conf.json & server_pid=$!
"$hg" -db domain-ip-set-rules-sample.db client_example.conf.json & client_pid=$!

function wait_until_listening() {
  local i
  for ((i = 0; i < 10; i++)); do
    if ! kill -0 "$client_pid" 2>/dev/null || ! kill -0 "$server_pid" 2>/dev/null; then
      echo "hg stopped before it started to listen on port $1"
      exit 1
    fi
    if is_listening "$1"; then
      return
    fi
    sleep 0.1
  done
  echo "hg did not start to listen on port $1 in 1 seconds"
  exit 1
}

wait_until_listening "$server_tls_port"
wait_until_listening "$client_http_socks_port"

curl -sSf --max-time 100 -x http://127.0.0.1:$client_http_socks_port -o /dev/null -U username:password http://example.com
curl -sSf --max-time 100 -x http://127.0.0.1:$client_http_socks_port -o /dev/null -U username:password https://example.com
curl -sSf --max-time 100 -x socks5h://127.0.0.1:$client_http_socks_port -o /dev/null -U username:password http://example.com
curl -sSf --max-time 100 -x socks5h://127.0.0.1:$client_http_socks_port -o /dev/null -U username:password https://example.com

echo "Success"
