#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
dir=$(mktemp -d /tmp/cc-lock.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
/usr/bin/python3 -c 'import json;print("static char policy[] = "+json.dumps(open("locked.sb").read())+";")' > "$dir/policy.h"
clang -mmacosx-version-min=14.0 -Wall -Wextra -Werror -I"$dir" locked-run.c -o "$1"
