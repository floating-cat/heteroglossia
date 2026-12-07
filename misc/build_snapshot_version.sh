#!/bin/bash

set -e
trap "exit" INT

project_path=$(dirname "$(dirname "$(realpath "$0")")")
cd "$project_path"
goreleaser build --snapshot --clean --single-target -f "$project_path"/.goreleaser.yaml
