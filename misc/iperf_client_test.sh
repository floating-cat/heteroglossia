#!/bin/bash

set -e

misc_path=$(dirname "$(realpath "$0")")
proxychains4 -f "$misc_path/proxychains.conf" iperf -c 127.0.0.1
