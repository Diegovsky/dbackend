#!/bin/zsh
set -e

JWT_SECRET=$(cat ./tutorial.conf | rg jwt-secret | cut -d= -f2 | jq -r .)

_base64 () { openssl base64 -e -A | tr '+/' '-_' | tr -d '='; }

header=$(printf '{"alg":"HS256","typ":"JWT"}' | _base64)

payload=$(printf "{\"role\":\"todo_user\"}" | _base64)

signature=$(printf "$header.$payload" | openssl dgst -sha256 -hmac "$JWT_SECRET" -binary | _base64)

echo "$header.$payload.$signature"
