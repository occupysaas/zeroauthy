#!/usr/bin/env bash
set -euo pipefail
trap 'echo "Failure in ${BASH_SOURCE[0]} at line $LINENO" >&2' ERR
cd "$(dirname "$0")"
umask 077
[[ ${1:-} =~ ^[1-9][0-9]*$ ]]
host=load.zeroauthy.localhost
origin="https://$host:18443"
post() {
    curl -fsS --noproxy '*' --resolve "$host:18443:127.0.0.1" --cacert out/runtime/cert.pem \
        -H 'Content-Type: application/json' "${auth[@]}" --data-binary @- "$origin/$1"
}
auth=()
token=$(jq -n --rawfile secret out/runtime/seed-secret --arg aud "$origin/api/v2/" \
    '{client_id:"load-seeder",client_secret:$secret,grant_type:"client_credentials",audience:$aud}' |
    post oauth/token | jq -er .access_token)
auth=(-H "Authorization: Bearer $token")
redirect_uri=https://callback.example.test/login
client=$(jq -n --arg uri "$redirect_uri" '{name:"Load web",app_type:"regular_web",
    is_first_party:true,token_endpoint_auth_method:"client_secret_post",callbacks:[$uri],
    grant_types:["authorization_code","password","http://auth0.com/oauth/grant-type/password-realm"]}' | post api/v2/clients)
id=$(jq -er .client_id <<<"$client")
secret=$(jq -er .client_secret <<<"$client")
printf 'client_id=%s\nclient_secret=%s\nredirect_uri=%s\n' "$id" "$secret" "$redirect_uri" >out/client.env
jq -n --arg id "$id" '{name:"Load-DB",strategy:"auth0",enabled_clients:[$id,"load-seeder"]}' |
    post api/v2/connections >/dev/null
echo username,password >out/users.csv
for ((i=1; i<=$1; i++)); do
    username="load-$i@example.test"
    password="Aa1!$(openssl rand -hex 20)"
    jq -n --arg user "$username" --arg pw "$password" \
        '{connection:"Load-DB",email:$user,password:$pw,email_verified:true}' | post api/v2/users >/dev/null
    printf '%s,%s\n' "$username" "$password" >>out/users.csv
done
