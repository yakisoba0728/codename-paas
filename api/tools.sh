#!/bin/sh
# Sourced by the contract scripts.
set -eu
contract_tools=${CODENAME_CONTRACT_TOOLS:-"${XDG_CACHE_HOME:-$HOME/.cache}/codename/contract-tools"}
mkdir -p "$contract_tools"
contract_tools=$(cd "$contract_tools" && pwd)

ensure_tool() {
    tool=$1
    package=$2
    module=$3
    version=$4
    if ! go version -m "$contract_tools/$tool" 2>/dev/null | awk -v mod="$module" -v ver="$version" '
        $1 == "mod" && $2 == mod && $3 == ver { found = 1 }
        END { exit !found }
    '; then
        GOBIN="$contract_tools" go install "$package@$version"
    fi
}

prepare_buf() {
    ensure_tool buf github.com/bufbuild/buf/cmd/buf github.com/bufbuild/buf v1.75.0
}
