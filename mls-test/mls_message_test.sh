#!/usr/bin/env bash

set -Eeuo pipefail

# Public Wire endpoints.
MLS_DOMAIN="${MLS_DOMAIN:-example.com}"
MLS_API_ROOT="${MLS_API_ROOT:-https://nginz-https.${MLS_DOMAIN}}"
MLS_API_VERSION="${MLS_API_VERSION:-v7}"
MLS_API_BASE="${MLS_API_ROOT%/}/${MLS_API_VERSION}"
MLS_WS_ROOT="${MLS_WS_ROOT:-wss://nginz-ssl.${MLS_DOMAIN}}"

# This is the default local Kubernetes service-proxy address used by the
# smoke-test harness. Override it when the proxy is exposed elsewhere.
MLS_BRIG_API_ROOT="${MLS_BRIG_API_ROOT:-http://127.0.0.1:6443/api/v1/namespaces/wire/services/brig:8080/proxy}"

MLS_TEST_CLI="${MLS_TEST_CLI:-./mls-test-cli}"
MLS_CIPHERSUITE="${MLS_CIPHERSUITE:-0x0002}"
MLS_REMOVAL_KEY_FILE="${MLS_REMOVAL_KEY_FILE:?set MLS_REMOVAL_KEY_FILE to the raw MLS removal-key file}"
MLS_WORK_DIR="${MLS_WORK_DIR:-}"
MLS_REQUEST_TIMEOUT="${MLS_REQUEST_TIMEOUT:-30}"
MLS_EVENT_TIMEOUT="${MLS_EVENT_TIMEOUT:-30}"
MLS_CA_CERT="${MLS_CA_CERT:-}"
MLS_CLEANUP="${MLS_CLEANUP:-false}"
# kubectl run debug-pod --image=quay.io/wire/integration:5.25.0 --restart=Never --command -- sleep 86400
MLS_CLI_POD="${MLS_CLI_POD:-integration-pod}"
MLS_CLI_NAMESPACE="${MLS_CLI_NAMESPACE:-default}"
MLS_CLI_CONTAINER="${MLS_CLI_CONTAINER:-}"
MLS_CLI_PATH="${MLS_CLI_PATH:-/bin/mls-test-cli}"
MLS_CLI_WORK_DIR="${MLS_CLI_WORK_DIR:-/tmp/mlsmessaging-${USER:-wire}-$$}"
MLS_BRIG_PORT_FORWARD="${MLS_BRIG_PORT_FORWARD:-true}"
MLS_BRIG_NAMESPACE="${MLS_BRIG_NAMESPACE:-default}"
MLS_BRIG_SERVICE="${MLS_BRIG_SERVICE:-brig}"
MLS_BRIG_SERVICE_PORT="${MLS_BRIG_SERVICE_PORT:-8080}"

WORK_DIR=""
WS_PID=""
WS_FEED_PID=""
WS_FIFO=""
WS_LOG=""
WS_ERR=""
BRIG_PORT_FORWARD_PID=""
CLI_MODE="local"

OWNER_ID=""
OWNER_TEAM=""
OWNER_DOMAIN=""
OWNER_EMAIL=""
OWNER_PASSWORD=""
OWNER_COOKIE=""
OWNER_TOKEN=""
OWNER_CLIENT=""
OWNER_STORE=""

MEMBER_ID=""
MEMBER_TEAM=""
MEMBER_DOMAIN=""
MEMBER_EMAIL=""
MEMBER_PASSWORD=""
MEMBER_COOKIE=""
MEMBER_TOKEN=""
MEMBER_CLIENT=""
MEMBER_STORE=""

MLS_SCHEME=""
REMOVAL_KEY=""
CONVERSATION_ID=""
CONVERSATION_DOMAIN=""
GROUP_ID=""

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    [[ "${MLS_CLEANUP}" == "true" ]] || return 0

    if [[ -n "${BRIG_PORT_FORWARD_PID}" ]] &&
        kill -0 "${BRIG_PORT_FORWARD_PID}" 2>/dev/null; then
        kill "${BRIG_PORT_FORWARD_PID}" 2>/dev/null || true
        wait "${BRIG_PORT_FORWARD_PID}" 2>/dev/null || true
    fi
    if [[ -n "${WS_PID}" ]] && kill -0 "${WS_PID}" 2>/dev/null; then
        kill "${WS_PID}" 2>/dev/null || true
        wait "${WS_PID}" 2>/dev/null || true
    fi
    if [[ -n "${WS_FEED_PID}" ]] && kill -0 "${WS_FEED_PID}" 2>/dev/null; then
        kill "${WS_FEED_PID}" 2>/dev/null || true
        wait "${WS_FEED_PID}" 2>/dev/null || true
    fi
    [[ -z "${WS_FIFO}" ]] || rm -f "${WS_FIFO}"
    if [[ -z "${MLS_WORK_DIR:-}" && -n "${WORK_DIR}" ]]; then
        rm -rf "${WORK_DIR}"
    fi
    if [[ "${CLI_MODE}" == "pod" ]]; then
        kubectl_exec /bin/sh -c "rm -rf '${MLS_CLI_WORK_DIR}'" 2>/dev/null || true
    fi
}
trap cleanup EXIT

require_tools() {
    local tool
    for tool in curl jq openssl python3; do
        command -v "${tool}" >/dev/null 2>&1 || die "${tool} is required"
    done
    if [[ -n "${MLS_CLI_POD}" ]]; then
        command -v kubectl >/dev/null 2>&1 || die "kubectl is required for MLS_CLI_POD"
        kubectl -n "${MLS_CLI_NAMESPACE}" get pod "${MLS_CLI_POD}" \
            -o jsonpath='{.status.phase}' | grep -qx Running ||
            die "MLS_CLI_POD is not running: ${MLS_CLI_NAMESPACE}/${MLS_CLI_POD}"
        kubectl_cli --version >/dev/null ||
            die "cannot execute ${MLS_CLI_PATH} in ${MLS_CLI_NAMESPACE}/${MLS_CLI_POD}"
        kubectl_exec /bin/sh -c 'command -v cat >/dev/null' ||
            die "cat is required in the MLS CLI pod"
        CLI_MODE="pod"
    else
        [[ -x "${MLS_TEST_CLI}" ]] ||
            die "MLS_TEST_CLI is not executable: ${MLS_TEST_CLI}"
    fi
    if ! command -v websocat >/dev/null 2>&1 && ! command -v wscat >/dev/null 2>&1; then
        die "websocat or wscat is required for MLS websocket events"
    fi
}

kubectl_args() {
    printf '%s\n' -n "${MLS_CLI_NAMESPACE}"
    if [[ -n "${MLS_CLI_CONTAINER}" ]]; then
        printf '%s\n' -c "${MLS_CLI_CONTAINER}"
    fi
}

kubectl_exec() {
    local -a args
    mapfile -t args < <(kubectl_args)
    kubectl "${args[@]}" exec "${MLS_CLI_POD}" -- "$@"
}

kubectl_exec_stdin() {
    local -a args
    mapfile -t args < <(kubectl_args)
    kubectl "${args[@]}" exec -i "${MLS_CLI_POD}" -- "$@"
}

kubectl_cli() {
    kubectl_exec "${MLS_CLI_PATH}" "$@"
}

kubectl_cli_stdin() {
    kubectl_exec_stdin "${MLS_CLI_PATH}" "$@"
}

start_brig_port_forward() {
    local port
    [[ "${MLS_BRIG_PORT_FORWARD}" == "true" ]] || return 0
    command -v kubectl >/dev/null 2>&1 || die "kubectl is required for Brig port forwarding"
    port="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
    kubectl -n "${MLS_BRIG_NAMESPACE}" port-forward \
        "svc/${MLS_BRIG_SERVICE}" "${port}:${MLS_BRIG_SERVICE_PORT}" \
        >"${WORK_DIR}/brig-port-forward.log" 2>&1 &
    BRIG_PORT_FORWARD_PID=$!
    for _ in {1..20}; do
        if ! kill -0 "${BRIG_PORT_FORWARD_PID}" 2>/dev/null; then
            sed -n '1,20p' "${WORK_DIR}/brig-port-forward.log" >&2 || true
            die "Brig port-forward exited before becoming ready"
        fi
        if curl --silent --show-error --max-time 1 -o /dev/null \
            "http://127.0.0.1:${port}/i/users"; then
            MLS_BRIG_API_ROOT="http://127.0.0.1:${port}"
            return
        fi
        sleep 0.2
    done
    die "timed out waiting for Brig port-forward"
}

setup_work_dir() {
    if [[ -n "${MLS_WORK_DIR}" ]]; then
        WORK_DIR="${MLS_WORK_DIR}"
        mkdir -p "${WORK_DIR}"
    else
        WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mlsmessaging.XXXXXX")"
    fi
    mkdir -p "${WORK_DIR}/stores"
    OWNER_STORE="${WORK_DIR}/stores/a.db"
    MEMBER_STORE="${WORK_DIR}/stores/b.db"
    WS_LOG="${WORK_DIR}/websocket.log"
    WS_ERR="${WORK_DIR}/websocket.err"
    if [[ "${CLI_MODE}" == "pod" ]]; then
        kubectl_exec /bin/sh -c "mkdir -p '${MLS_CLI_WORK_DIR}'"
    fi
}

pod_sync_in() {
    local local_file=$1
    local remote_file=$2
    kubectl_exec /bin/sh -c "mkdir -p \"$(dirname "${remote_file}")\""
    kubectl_exec_stdin /bin/sh -c 'cat > "$1"' sh "${remote_file}" <"${local_file}"
}

pod_sync_out() {
    local remote_file=$1
    local local_file=$2
    kubectl_exec /bin/sh -c "test -f \"${remote_file}\"" || return 0
    kubectl_exec /bin/sh -c "cat \"${remote_file}\"" >"${local_file}"
}

pod_prepare_cli_args() {
    POD_CLI_ARGS=()
    local arg remote
    if [[ -f "$1" ]]; then
        pod_sync_in "$1" "${MLS_CLI_WORK_DIR}/$(basename "$1")"
    fi
    shift
    for arg in "$@"; do
        if [[ "${arg}" == "${WORK_DIR}"/* ]]; then
            remote="${MLS_CLI_WORK_DIR}/${arg#"${WORK_DIR}"/}"
            if [[ -f "${arg}" ]]; then
                pod_sync_in "${arg}" "${remote}"
            fi
            POD_CLI_ARGS+=("${remote}")
        else
            POD_CLI_ARGS+=("${arg}")
        fi
    done
}

pod_sync_cli_outputs() {
    local arg remote
    for arg in "${POD_CLI_ARGS[@]}"; do
        [[ "${arg}" == "${MLS_CLI_WORK_DIR}"/* ]] || continue
        remote="${arg}"
        pod_sync_out "${remote}" "${WORK_DIR}/${remote#"${MLS_CLI_WORK_DIR}"/}"
    done
}

curl_args() {
    printf '%s\n' \
        --silent \
        --show-error \
        --connect-timeout "${MLS_REQUEST_TIMEOUT}" \
        --max-time "${MLS_REQUEST_TIMEOUT}"
    if [[ -n "${MLS_CA_CERT}" ]]; then
        printf '%s\n' --cacert "${MLS_CA_CERT}"
    fi
}

urlencode() {
    printf '%s' "$1" | jq -sRr @uri
}

random_hex() {
    openssl rand -hex "$1"
}

random_password() {
    openssl rand -base64 24 | tr -d '=+/\n' | cut -c1-32
}

json_field() {
    local file=$1
    local filter=$2
    jq -er "${filter}" "${file}"
}

expect_status() {
    local actual=$1
    local expected=$2
    local description=$3
    [[ "${actual}" == "${expected}" ]] || die "${description}: HTTP ${actual}, expected ${expected}"
}

api_json() {
    local method=$1
    local url=$2
    local expected=$3
    local output=$4
    local token="${5:-}"
    local cookie="${6:-}"
    local body="${7:-}"
    local z_user="${8:-}"
    local headers="${output}.headers"
    local args
    local actual

    mapfile -t args < <(curl_args)
    if [[ -n "${token}" ]]; then
        args+=(-H "Authorization: Bearer ${token}")
    fi
    if [[ -n "${cookie}" ]]; then
        args+=(-H "Cookie: zuid=${cookie}")
    fi
    if [[ -n "${z_user}" ]]; then
        args+=(-H "Z-User: ${z_user}")
    fi
    if [[ -n "${body}" ]]; then
        args+=(-H "Content-Type: application/json" --data-binary "@${body}")
    elif [[ "${method}" != "GET" ]]; then
        args+=(-H "Content-Type: application/json")
    fi
    actual="$(curl "${args[@]}" -X "${method}" -D "${headers}" -o "${output}" -w '%{http_code}' "${url}")" ||
        die "${method} ${url}: request failed"
    expect_status "${actual}" "${expected}" "${method} ${url}"
}

api_binary() {
    local method=$1
    local url=$2
    local expected=$3
    local output=$4
    local content_type=$5
    local token="${6:-}"
    local input="${7:-}"
    local headers="${output}.headers"
    local args
    local actual

    mapfile -t args < <(curl_args)
    args+=(-H "Content-Type: ${content_type}")
    if [[ -n "${token}" ]]; then
        args+=(-H "Authorization: Bearer ${token}")
    fi
    if [[ -n "${input}" ]]; then
        args+=(--data-binary "@${input}")
    fi
    actual="$(curl "${args[@]}" -X "${method}" -D "${headers}" -o "${output}" -w '%{http_code}' "${url}")" ||
        die "${method} ${url}: request failed"
    expect_status "${actual}" "${expected}" "${method} ${url}"
}

api_get_with_headers() {
    local url=$1
    local expected=$2
    local output=$3
    local headers=$4
    local token="${5:-}"
    local args
    local actual

    mapfile -t args < <(curl_args)
    if [[ -n "${token}" ]]; then
        args+=(-H "Authorization: Bearer ${token}")
    fi
    actual="$(curl "${args[@]}" -X GET -D "${headers}" -o "${output}" -w '%{http_code}' "${url}")" ||
        die "GET ${url}: request failed"
    expect_status "${actual}" "${expected}" "GET ${url}"
}

run_cli() {
    local store=$1
    shift
    printf 'mls-test-cli --store %s %s\n' "${store}" "$*" >&2
    if [[ "${CLI_MODE}" == "pod" ]]; then
        pod_prepare_cli_args "${store}" "$@"
        kubectl_cli --store "${MLS_CLI_WORK_DIR}/$(basename "${store}")" "${POD_CLI_ARGS[@]}"
    else
        "${MLS_TEST_CLI}" --store "${store}" "$@"
    fi
}

run_cli_to_file() {
    local output=$1
    local store=$2
    shift 2
    printf 'mls-test-cli --store %s %s > %s\n' "${store}" "$*" "${output}" >&2
    if [[ "${CLI_MODE}" == "pod" ]]; then
        pod_prepare_cli_args "${store}" "$@"
        kubectl_cli --store "${MLS_CLI_WORK_DIR}/$(basename "${store}")" "${POD_CLI_ARGS[@]}" >"${output}"
        pod_sync_cli_outputs
    else
        "${MLS_TEST_CLI}" --store "${store}" "$@" >"${output}"
    fi
}

run_cli_with_stdin() {
    local store=$1
    local input=$2
    shift 2
    printf 'mls-test-cli --store %s %s < %s\n' "${store}" "$*" "${input}" >&2
    if [[ "${CLI_MODE}" == "pod" ]]; then
        pod_prepare_cli_args "${store}" "$@"
        kubectl_cli_stdin --store "${MLS_CLI_WORK_DIR}/$(basename "${store}")" "${POD_CLI_ARGS[@]}" <"${input}"
        pod_sync_cli_outputs
    else
        "${MLS_TEST_CLI}" --store "${store}" "$@" <"${input}"
    fi
}

new_user() {
    local role=$1
    local store=$2
    local prefix
    prefix="wg-${role}-$(random_hex 6)"

    if [[ "${role}" == "owner" ]]; then
        OWNER_EMAIL="${MLS_OWNER_EMAIL:-${prefix}@${MLS_DOMAIN}}"
        OWNER_PASSWORD="${MLS_OWNER_PASSWORD:-$(random_password)}"
        OWNER_STORE="${store}"
    else
        MEMBER_EMAIL="${MLS_MEMBER_EMAIL:-${prefix}@${MLS_DOMAIN}}"
        MEMBER_PASSWORD="${MLS_MEMBER_PASSWORD:-$(random_password)}"
        MEMBER_STORE="${store}"
    fi
}

create_user() {
    local role=$1
    local body="${WORK_DIR}/${role}-create-user.json"
    local response="${WORK_DIR}/${role}-create-user.response.json"
    local email password name team_code

    if [[ "${role}" == "owner" ]]; then
        email="${OWNER_EMAIL}"
        password="${OWNER_PASSWORD}"
        name="wire-lab owner"
        jq -n \
            --arg name "${name}" \
            --arg email "${email}" \
            --arg password "${password}" \
            '{name:$name,email:$email,password:$password,team:{name:"wire-lab smoke",icon:"default"}}' >"${body}"
    else
        email="${MEMBER_EMAIL}"
        password="${MEMBER_PASSWORD}"
        name="wire-lab member"
        team_code=$2
        jq -n \
            --arg name "${name}" \
            --arg email "${email}" \
            --arg password "${password}" \
            --arg team_code "${team_code}" \
            '{name:$name,email:$email,password:$password,team_code:$team_code}' >"${body}"
    fi

    api_json POST "${MLS_BRIG_API_ROOT}/i/users" 201 "${response}" "" "" "${body}"

    if [[ "${role}" == "owner" ]]; then
        OWNER_ID="$(json_field "${response}" '.id')"
        OWNER_TEAM="$(json_field "${response}" '.team')"
        OWNER_DOMAIN="$(json_field "${response}" '.qualified_id.domain')"
    else
        MEMBER_ID="$(json_field "${response}" '.id')"
        MEMBER_TEAM="$(json_field "${response}" '.team')"
        MEMBER_DOMAIN="$(json_field "${response}" '.qualified_id.domain')"
        [[ "${MEMBER_TEAM}" == "${OWNER_TEAM}" ]] || die "member was created in another team"
    fi
}

invite_member() {
    local invitation_response="${WORK_DIR}/invitation.json"
    local code_response="${WORK_DIR}/invitation-code.json"
    local invitation_id
    local team
    local email

    team="$(urlencode "${OWNER_TEAM}")"
    email="${MEMBER_EMAIL}"
    jq -n \
        --arg email "${email}" \
        '{email:$email,name:"Replace with name",inviter_name:"Team admin"}' \
        >"${WORK_DIR}/invitation.request.json"
    api_json POST "${MLS_BRIG_API_ROOT}/teams/${team}/invitations" 201 "${invitation_response}" "" "" \
        "${WORK_DIR}/invitation.request.json" "${OWNER_ID}"
    invitation_id="$(json_field "${invitation_response}" '.id')"

    api_json GET \
        "${MLS_BRIG_API_ROOT}/i/teams/invitation-code?team=$(urlencode "${OWNER_TEAM}")&invitation_id=$(urlencode "${invitation_id}")" \
        200 "${code_response}"
    json_field "${code_response}" '.code'
}

login_user() {
    local role=$1
    local email password id
    local send_request="${WORK_DIR}/${role}-verification.request.json"
    local send_response="${WORK_DIR}/${role}-verification.response"
    local code_response="${WORK_DIR}/${role}-verification-code.json"
    local login_request="${WORK_DIR}/${role}-login.request.json"
    local login_response="${WORK_DIR}/${role}-login.response.json"
    local login_headers="${WORK_DIR}/${role}-login.headers"
    local code cookie
    local token

    if [[ "${role}" == "owner" ]]; then
        email="${OWNER_EMAIL}"
        password="${OWNER_PASSWORD}"
        id="${OWNER_ID}"
    else
        email="${MEMBER_EMAIL}"
        password="${MEMBER_PASSWORD}"
        id="${MEMBER_ID}"
    fi

    jq -n --arg email "${email}" '{action:"login",email:$email}' >"${send_request}"
    api_json POST "${MLS_API_BASE}/verification-code/send" 200 "${send_response}" "" "" "${send_request}"

    api_json GET "${MLS_BRIG_API_ROOT}/i/users/$(urlencode "${id}")/verification-code/login" \
        200 "${code_response}"
    code="$(jq -er 'if . == null then "" else . end' "${code_response}")"

    if [[ -n "${code}" ]]; then
        jq -n \
            --arg email "${email}" \
            --arg password "${password}" \
            --arg code "${code}" \
            '{email:$email,password:$password,label:"wire-lab-smoke",verification_code:$code}' >"${login_request}"
    else
        jq -n \
            --arg email "${email}" \
            --arg password "${password}" \
            '{email:$email,password:$password,label:"wire-lab-smoke"}' >"${login_request}"
    fi

    local args
    mapfile -t args < <(curl_args)
    args+=(-H "Content-Type: application/json" --data-binary "@${login_request}")
    token="$(curl "${args[@]}" -X POST -D "${login_headers}" -o "${login_response}" -w '%{http_code}' "${MLS_API_BASE}/login")" ||
        die "POST ${MLS_API_BASE}/login: request failed"
    expect_status "${token}" 200 "POST ${MLS_API_BASE}/login"

    cookie="$(
        awk 'BEGIN { IGNORECASE=1 }
             /^Set-Cookie:/ {
                 line=$0
                 sub(/^Set-Cookie:[[:space:]]*/, "", line)
                 split(line, fields, ";")
                 if (fields[1] ~ /^zuid=/) {
                     sub(/^zuid=/, "", fields[1])
                     value=fields[1]
                 }
             }
             END { if (value != "") print value }' "${login_headers}"
    )"
    [[ -n "${cookie}" ]] || die "${role} login returned no zuid cookie"

    local access_token
    access_token="$(json_field "${login_response}" '.access_token')"
    [[ -n "${access_token}" ]] || die "${role} login returned no access token"

    if [[ "${role}" == "owner" ]]; then
        OWNER_COOKIE="${cookie}"
        OWNER_TOKEN="${access_token}"
    else
        MEMBER_COOKIE="${cookie}"
        MEMBER_TOKEN="${access_token}"
    fi
}

scheme_for_ciphersuite() {
    case "${MLS_CIPHERSUITE}" in
        0x0001) MLS_SCHEME="ed25519" ;;
        0x0002) MLS_SCHEME="ecdsa_secp256r1_sha256" ;;
        0x0003) MLS_SCHEME="ed25519" ;;
        0x0005) MLS_SCHEME="ecdsa_secp521r1_sha512" ;;
        0x0007) MLS_SCHEME="ecdsa_secp384r1_sha384" ;;
        *) die "unsupported MLS ciphersuite: ${MLS_CIPHERSUITE}" ;;
    esac
}

public_key_bytes() {
    local private_key=$1
    local output=$2
    openssl pkey -in "${private_key}" -pubout -outform DER 2>/dev/null | tail -c 32 >"${output}"
    [[ "$(wc -c <"${output}")" == 32 ]] || die "could not extract an Ed25519 public key"
}

generate_prekeys() {
    local output=$1
    local key_dir="${WORK_DIR}/$(basename "${output}").keys"
    mkdir -p "${key_dir}"

    openssl genpkey -algorithm ED25519 -out "${key_dir}/identity.key" 2>/dev/null
    openssl genpkey -algorithm ED25519 -out "${key_dir}/one.key" 2>/dev/null
    openssl genpkey -algorithm ED25519 -out "${key_dir}/two.key" 2>/dev/null
    openssl genpkey -algorithm ED25519 -out "${key_dir}/last.key" 2>/dev/null

    public_key_bytes "${key_dir}/identity.key" "${key_dir}/identity.pub"
    public_key_bytes "${key_dir}/one.key" "${key_dir}/one.pub"
    public_key_bytes "${key_dir}/two.key" "${key_dir}/two.pub"
    public_key_bytes "${key_dir}/last.key" "${key_dir}/last.pub"

    python3 - "${key_dir}/identity.pub" "${key_dir}/one.pub" "${key_dir}/two.pub" \
        "${key_dir}/last.pub" >"${output}" <<'PY'
import base64
import json
import pathlib
import sys

identity = pathlib.Path(sys.argv[1]).read_bytes()
one = pathlib.Path(sys.argv[2]).read_bytes()
two = pathlib.Path(sys.argv[3]).read_bytes()
last = pathlib.Path(sys.argv[4]).read_bytes()

if any(len(key) != 32 for key in (identity, one, two, last)):
    raise SystemExit("Ed25519 public key is not 32 bytes")

def cbor_uint(value):
    if value < 24:
        return bytes([value])
    if value <= 0xff:
        return b"\x18" + bytes([value])
    if value <= 0xffff:
        return b"\x19" + value.to_bytes(2, "big")
    if value <= 0xffffffff:
        return b"\x1a" + value.to_bytes(4, "big")
    return b"\x1b" + value.to_bytes(8, "big")

def prekey(identifier, public):
    data = b"\xa5\x00\x01\x01"
    data += cbor_uint(identifier)
    data += b"\x02\xa1\x00\x58\x20" + public
    data += b"\x03\xa1\x00\xa1\x00\x58\x20" + identity
    data += b"\x04\xf6"
    return base64.b64encode(data).decode()

print(json.dumps({
    "prekeys": [
        {"id": 1, "key": prekey(1, one)},
        {"id": 2, "key": prekey(2, two)},
    ],
    "lastkey": {"id": 65535, "key": prekey(65535, last)},
}))
PY
}

register_client() {
    local role=$1
    local email password cookie token
    local client_response="${WORK_DIR}/${role}-client.response.json"
    local access_response="${WORK_DIR}/${role}-access.response.json"
    local prekeys="${WORK_DIR}/${role}-prekeys.json"
    local client_request="${WORK_DIR}/${role}-client.request.json"
    local client

    if [[ "${role}" == "owner" ]]; then
        email="${OWNER_EMAIL}"
        password="${OWNER_PASSWORD}"
        cookie="${OWNER_COOKIE}"
        token="${OWNER_TOKEN}"
    else
        email="${MEMBER_EMAIL}"
        password="${MEMBER_PASSWORD}"
        cookie="${MEMBER_COOKIE}"
        token="${MEMBER_TOKEN}"
    fi

    generate_prekeys "${prekeys}"
    jq -n \
        --arg password "${password}" \
        --argjson prekeys "$(jq '.prekeys' "${prekeys}")" \
        --argjson lastkey "$(jq '.lastkey' "${prekeys}")" \
        '{
            type:"permanent",
            class:"desktop",
            label:"wire-lab smoke",
            cookie:"wire-lab-smoke",
            password:$password,
            prekeys:$prekeys,
            lastkey:$lastkey
        }' >"${client_request}"
    api_json POST "${MLS_API_BASE}/clients" 201 "${client_response}" "${token}" "" "${client_request}"
    client="$(json_field "${client_response}" '.id')"

    api_json POST "${MLS_API_BASE}/access?client_id=$(urlencode "${client}")" 200 \
        "${access_response}" "" "${cookie}"
    token="$(json_field "${access_response}" '.access_token')"

    if [[ "${role}" == "owner" ]]; then
        OWNER_CLIENT="${client}"
        OWNER_TOKEN="${token}"
    else
        MEMBER_CLIENT="${client}"
        MEMBER_TOKEN="${token}"
    fi
}

init_mls() {
    local role=$1
    local id domain client store public_key public_key_b64
    local request response

    if [[ "${role}" == "owner" ]]; then
        id="${OWNER_ID}"
        domain="${OWNER_DOMAIN}"
        client="${OWNER_CLIENT}"
        store="${OWNER_STORE}"
    else
        id="${MEMBER_ID}"
        domain="${MEMBER_DOMAIN}"
        client="${MEMBER_CLIENT}"
        store="${MEMBER_STORE}"
    fi

    run_cli "${store}" init --ciphersuite "${MLS_CIPHERSUITE}" -t basic \
        "${id}:${client}@${domain}"

    public_key="${WORK_DIR}/${role}-mls-public-key"
    run_cli_to_file "${public_key}" "${store}" public-key
    [[ -s "${public_key}" ]] || die "${role} MLS client returned an empty public key"
    public_key_b64="$(base64 -w0 "${public_key}")"

    request="${WORK_DIR}/${role}-mls-key.request.json"
    response="${WORK_DIR}/${role}-mls-key.response"
    jq -n \
        --arg scheme "${MLS_SCHEME}" \
        --arg public_key "${public_key_b64}" \
        '{prekeys:[],mls_public_keys:{($scheme):$public_key}}' >"${request}"

    if [[ "${role}" == "owner" ]]; then
        api_json PUT "${MLS_API_BASE}/clients/$(urlencode "${client}")" 200 \
            "${response}" "${OWNER_TOKEN}" "" "${request}"
    else
        api_json PUT "${MLS_API_BASE}/clients/$(urlencode "${client}")" 200 \
            "${response}" "${MEMBER_TOKEN}" "" "${request}"
    fi
}

mls_keys() {
    local response="${WORK_DIR}/mls-public-keys.response"
    local expected published

    api_json GET "${MLS_API_BASE}/mls/public-keys" 200 "${response}" "${OWNER_TOKEN}"
    expected="$(base64 -w0 "${MLS_REMOVAL_KEY_FILE}")"
    published="$(jq -er --arg scheme "${MLS_SCHEME}" '.removal[$scheme] // empty' "${response}")"
    [[ "${expected}" == "${published}" ]] ||
        die "published MLS removal key does not match ${MLS_REMOVAL_KEY_FILE} for ${MLS_SCHEME}"
    REMOVAL_KEY="${WORK_DIR}/removal-key"
    cp "${MLS_REMOVAL_KEY_FILE}" "${REMOVAL_KEY}"
}

create_mls_conversation() {
    local request="${WORK_DIR}/conversation.request.json"
    local response="${WORK_DIR}/conversation.response.json"

    jq -n \
        --arg name "wire-lab smoke mls" \
        --arg team "${OWNER_TEAM}" \
        '{name:$name,protocol:"mls",qualified_users:[],team:{teamid:$team,managed:false}}' >"${request}"
    api_json POST "${MLS_API_BASE}/conversations" 201 "${response}" "${OWNER_TOKEN}" "" "${request}"

    CONVERSATION_ID="$(json_field "${response}" '.qualified_id.id')"
    CONVERSATION_DOMAIN="$(json_field "${response}" '.qualified_id.domain')"
    GROUP_ID="$(json_field "${response}" '.group_id')"
}

start_websocket() {
    local url="${MLS_WS_ROOT%/}/await?client=$(urlencode "${MEMBER_CLIENT}")"
    : >"${WS_LOG}"
    : >"${WS_ERR}"

    if [[ -n "${MLS_CA_CERT}" ]]; then
        export SSL_CERT_FILE="${MLS_CA_CERT}"
        export NODE_EXTRA_CA_CERTS="${MLS_CA_CERT}"
    fi

    # Keep stdin open. A named FIFO avoids coprocess file descriptors being
    # closed when the background websocket client is launched.
    WS_FIFO="${WORK_DIR}/websocket.stdin"
    mkfifo "${WS_FIFO}"
    tail -f /dev/null >"${WS_FIFO}" &
    WS_FEED_PID=$!

    if command -v websocat >/dev/null 2>&1; then
        websocat -H="Authorization: Bearer ${MEMBER_TOKEN}" "${url}" \
            <"${WS_FIFO}" \
            >"${WS_LOG}" 2>"${WS_ERR}" &
    else
        wscat -c "${url}" -H "Authorization: Bearer ${MEMBER_TOKEN}" \
            <"${WS_FIFO}" \
            >"${WS_LOG}" 2>"${WS_ERR}" &
    fi
    WS_PID=$!
    for _ in {1..25}; do
        if ! kill -0 "${WS_PID}" 2>/dev/null; then
            sed -n '1,20p' "${WS_ERR}" >&2 || true
            die "could not start the MLS websocket"
        fi
        if grep -q 'Connected' "${WS_LOG}" 2>/dev/null; then
            return
        fi
        sleep 0.2
    done
}

await_event() {
    local event_type=$1
    local expected_file=$2
    local description=$3
    local expected
    local deadline

    expected="$(base64 -w0 "${expected_file}")"
    deadline=$((SECONDS + MLS_EVENT_TIMEOUT))
    while ((SECONDS < deadline)); do
        if [[ -s "${WS_LOG}" ]]; then
            while IFS= read -r event_line; do
                [[ -n "${event_line}" ]] || continue
                if jq -e \
                    --arg type "${event_type}" \
                    --arg conversation "${CONVERSATION_ID}" \
                    --arg owner "${OWNER_ID}" \
                    --arg expected "${expected}" \
                    '
                    .payload[]?
                    | select(.type == $type)
                    | select(.from == $owner)
                    | select(.qualified_conversation.id == $conversation)
                    | select(.data == $expected)
                    ' <<<"${event_line}" >/dev/null 2>&1; then
                    printf '%s: matched\n' "${description}"
                    return
                fi
            done <"${WS_LOG}"
        fi
        sleep 0.2
    done
    die "${description}: expected websocket event was not received"
}

mls_message() {
    local key_package_file="${WORK_DIR}/member-key-package"
    local key_package_b64
    local request response
    local group0="${WORK_DIR}/a-group-0"
    local group1="${WORK_DIR}/a-group-1"
    local group2="${WORK_DIR}/a-group-2"
    local member_group="${WORK_DIR}/b-group-1"
    local commit="${WORK_DIR}/commit"
    local welcome="${WORK_DIR}/welcome"
    local group_info="${WORK_DIR}/group-info"
    local bundle="${WORK_DIR}/commit-bundle"
    local message="${WORK_DIR}/message"
    local altered="${WORK_DIR}/message-altered"
    local plaintext
    local control_stderr="${WORK_DIR}/control.stderr"
    local control_stdout="${WORK_DIR}/control.stdout"
    local control_code

    run_cli_to_file "${key_package_file}" "${MEMBER_STORE}" \
        key-package create --ciphersuite "${MLS_CIPHERSUITE}"
    key_package_b64="$(base64 -w0 "${key_package_file}")"
    jq -n --arg key_package "${key_package_b64}" \
        '{key_packages:[$key_package]}' >"${WORK_DIR}/key-package.request.json"
    api_json POST "${MLS_API_BASE}/mls/key-packages/self/$(urlencode "${MEMBER_CLIENT}")" \
        201 "${WORK_DIR}/key-package.response" "${MEMBER_TOKEN}" "" \
        "${WORK_DIR}/key-package.request.json"

    create_mls_conversation

    run_cli_with_stdin "${OWNER_STORE}" "${REMOVAL_KEY}" \
        group create --removal-key - --group-out "${group0}" \
        --ciphersuite "${MLS_CIPHERSUITE}" "${GROUP_ID}"

    request="${WORK_DIR}/claim.request"
    : >"${request}"
    api_json POST \
        "${MLS_API_BASE}/mls/key-packages/claim/$(urlencode "${MEMBER_DOMAIN}")/$(urlencode "${MEMBER_ID}")?ciphersuite=$(urlencode "${MLS_CIPHERSUITE}")" \
        200 "${WORK_DIR}/claim.response.json" "${OWNER_TOKEN}" "" "${request}"

    jq -er --arg client "${MEMBER_CLIENT}" \
        '.key_packages[] | select(.client == $client) | .key_package' \
        "${WORK_DIR}/claim.response.json" | head -n1 | base64 -d >"${WORK_DIR}/member-key-package"
    [[ -s "${WORK_DIR}/member-key-package" ]] || die "claim response contained no member key package"

    run_cli_to_file "${commit}" "${OWNER_STORE}" \
        member add --group "${group0}" \
        --welcome-out "${welcome}" \
        --group-info-out "${group_info}" \
        --group-out "${group1}" \
        "${WORK_DIR}/member-key-package"

    python3 - "${commit}" "${group_info}" "${welcome}" "${bundle}" <<'PY'
import pathlib
import sys

commit, group_info, welcome, output = map(pathlib.Path, sys.argv[1:])
output.write_bytes(
    commit.read_bytes()
    + b"\x00\x01\x00\x04"
    + group_info.read_bytes()
    + welcome.read_bytes()
)
PY

    api_binary POST "${MLS_API_BASE}/mls/commit-bundles" 201 "${WORK_DIR}/commit.response" \
        "message/mls" "${OWNER_TOKEN}" "${bundle}"
    await_event "conversation.mls-welcome" "${welcome}" "MLS welcome"

    run_cli_with_stdin "${MEMBER_STORE}" "${welcome}" \
        group from-welcome --group-out "${member_group}" -

    plaintext="wire-lab smoke $(random_hex 4)"
    run_cli_to_file "${message}" "${OWNER_STORE}" \
        message --group-in "${group1}" "${plaintext}" --group-out "${group2}"

    api_binary POST "${MLS_API_BASE}/mls/messages" 201 "${WORK_DIR}/message.response" \
        "message/mls" "${OWNER_TOKEN}" "${message}"
    await_event "conversation.mls-message-add" "${message}" "MLS message"

    if run_cli_with_stdin "${MEMBER_STORE}" "${message}" show message - >"${WORK_DIR}/show-message.json"; then
        jq -r '.type // "unknown"' "${WORK_DIR}/show-message.json" |
            sed 's/_/ /g' |
            awk '{print "show message: " $0}'
    else
        printf 'show message: unavailable\n'
    fi

    python3 - "${message}" "${altered}" <<'PY'
import pathlib
import sys

source, output = map(pathlib.Path, sys.argv[1:])
data = bytearray(source.read_bytes())

if len(data) < 4 or data[:4] != b"\x00\x01\x00\x02":
    raise SystemExit("MLS message is not an MLS 1.0 PrivateMessage")

def vector(data, offset):
    if offset >= len(data):
        raise ValueError("truncated MLS vector")
    first = data[offset]
    size = 1 << (first >> 6)
    if size == 8 or offset + size > len(data):
        raise ValueError("invalid MLS vector length")
    length = first & 0x3f
    for value in data[offset + 1:offset + size]:
        length = (length << 8) | value
    start = offset + size
    end = start + length
    if end > len(data):
        raise ValueError("truncated MLS vector body")
    return end

offset = 4
offset = vector(data, offset)
if offset + 9 > len(data):
    raise ValueError("truncated MLS PrivateMessage")
offset += 9
offset = vector(data, offset)
offset = vector(data, offset)
offset = vector(data, offset)
if offset != len(data) or not data:
    raise ValueError("invalid MLS ciphertext framing")

data[-1] ^= 0xff
output.write_bytes(data)
PY

    set +e
    if [[ "${CLI_MODE}" == "pod" ]]; then
        pod_prepare_cli_args "${MEMBER_STORE}" consume \
            --group "${member_group}" \
            --group-out "${WORK_DIR}/b-group-control" -
        kubectl_cli_stdin --store "${MLS_CLI_WORK_DIR}/$(basename "${MEMBER_STORE}")" \
            "${POD_CLI_ARGS[@]}" <"${altered}" >"${control_stdout}" 2>"${control_stderr}"
    else
        "${MLS_TEST_CLI}" --store "${MEMBER_STORE}" consume \
            --group "${member_group}" \
            --group-out "${WORK_DIR}/b-group-control" - \
            <"${altered}" >"${control_stdout}" 2>"${control_stderr}"
    fi
    control_code=$?
    set -e
    if ((control_code == 0)); then
        die "negative-control MLS message was accepted"
    fi
    if ! grep -Eq 'UnableToDecrypt|AeadError' "${control_stderr}"; then
        die "negative-control MLS message failed without a decryption error"
    fi

    run_cli_with_stdin "${MEMBER_STORE}" "${message}" \
        consume --group "${member_group}" \
        --group-out "${WORK_DIR}/b-group-2" -
    printf 'MLS message: consumed successfully; negative control: refused\n'
}

main() {
    require_tools
    setup_work_dir
    start_brig_port_forward
    scheme_for_ciphersuite
    [[ -r "${MLS_REMOVAL_KEY_FILE}" ]] || die "cannot read MLS_REMOVAL_KEY_FILE"

    printf 'creating owner and member users\n'
    new_user owner "${OWNER_STORE}"
    create_user owner

    new_user member "${MEMBER_STORE}"
    local invitation_code
    invitation_code="$(invite_member)"
    create_user member "${invitation_code}"

    printf 'logging in owner and member\n'
    login_user owner
    login_user member

    printf 'registering clients and MLS public keys\n'
    register_client owner
    init_mls owner
    register_client member
    init_mls member

    printf 'checking MLS removal key\n'
    mls_keys

    printf 'opening MLS websocket\n'
    start_websocket

    printf 'sending MLS message\n'
    mls_message
}

main "$@"
