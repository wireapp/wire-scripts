# MLS messaging smoke script

`mls_message_test.sh` creates two users, creates an MLS conversation, sends an MLS
message, verifies the websocket events, and runs a negative decryption test.

The script requires access to Brig's **internal API**. Public nginz access alone
is not sufficient because user creation and invitations use internal Brig
endpoints.

## Requirements

The machine running the script needs:

- Bash
- `curl`
- `jq`
- `openssl`
- Python 3
- `kubectl` when using pod mode
- `wscat` or `websocat`

By default, the script executes `mls-test-cli` in a Kubernetes pod. The pod must
be running and contain `/bin/mls-test-cli`.

If a suitable pod is not running, create one with:

```bash
kubectl run integration-pod \
  --image=quay.io/wire/integration:5.25.0 \
  --restart=Never \
  --command -- sleep 86400
```

Then use:

```bash
MLS_CLI_POD=integration-pod MLS_CLI_NAMESPACE=default \
  bash ./mls_message_test.sh
```

Wait until the pod is running:

```bash
kubectl get pod integration-pod
```

## Variables

Only `MLS_REMOVAL_KEY_FILE` has no default and is required.

| Variable | Default | Description |
|---|---|---|
| `MLS_REMOVAL_KEY_FILE` | required | Raw MLS removal public-key bytes. See below. |
| `MLS_DOMAIN` | `wiab-stag-test.zinfradev.com` | Live Wire domain. |
| `MLS_API_ROOT` | `https://nginz-https.$MLS_DOMAIN` | Public nginz HTTP endpoint. |
| `MLS_API_VERSION` | `v7` | Public API version. |
| `MLS_WS_ROOT` | `wss://nginz-ssl.$MLS_DOMAIN` | Public websocket endpoint. |
| `MLS_CIPHERSUITE` | `0x0002` | MLS ciphersuite. |
| `MLS_CLI_POD` | `integration-pod` | Pod containing `mls-test-cli`. |
| `MLS_CLI_NAMESPACE` | `default` | Namespace containing the CLI pod. |
| `MLS_CLI_CONTAINER` | empty | Container name, when the pod has multiple containers. |
| `MLS_CLI_PATH` | `/bin/mls-test-cli` | CLI path inside the pod. |
| `MLS_CLI_WORK_DIR` | `/tmp/mlsmessaging-$USER-$$` | Temporary directory inside the pod. |
| `MLS_BRIG_API_ROOT` | local Kubernetes service proxy | Internal Brig API root. |
| `MLS_BRIG_PORT_FORWARD` | `true` | Start a local port-forward to Brig. |
| `MLS_BRIG_NAMESPACE` | `default` | Namespace containing the Brig service. |
| `MLS_BRIG_SERVICE` | `brig` | Brig Kubernetes service name. |
| `MLS_BRIG_SERVICE_PORT` | `8080` | Brig service port. |
| `MLS_OWNER_EMAIL` | generated | Owner email address. |
| `MLS_OWNER_PASSWORD` | generated | Owner password. |
| `MLS_MEMBER_EMAIL` | generated | Member email address. |
| `MLS_MEMBER_PASSWORD` | generated | Member password. |
| `MLS_WORK_DIR` | generated `/tmp` directory | Local working directory. |
| `MLS_REQUEST_TIMEOUT` | `30` | HTTP timeout in seconds. |
| `MLS_EVENT_TIMEOUT` | `30` | Websocket event timeout in seconds. |
| `MLS_CA_CERT` | empty | CA certificate for TLS clients. |
| `MLS_CLEANUP` | `false` | Enable cleanup. Disabled by default. |

For a Brig service in the `default` namespace, for example:

```bash
MLS_BRIG_NAMESPACE=defaut \
MLS_CLI_POD=integration-pod \
MLS_CLI_NAMESPACE=default \
MLS_REMOVAL_KEY_FILE="$PWD/removal-key.raw" \
  bash ./mls_message_test.sh
```

If Brig is already reachable through another internal address, set
`MLS_BRIG_API_ROOT` directly and use `MLS_BRIG_PORT_FORWARD=false`.

## Removal key

With the default ciphersuite `0x0002`, the script uses the scheme
`ecdsa_secp256r1_sha256`. `MLS_REMOVAL_KEY_FILE` must contain the raw,
uncompressed P-256 public key, not YAML, a key name, or the PEM private key.
The expected file size is 65 bytes.

The configured secret is normally selected from `secrets.yaml` with `yq`:

```bash
yq -r \
  '.galley.secrets.mlsPrivateKeys.removal.ecdsa_secp256r1_sha256' \
  wire-server-deploy/values/wire-server/secrets.yaml > removal-key.pem
```

Convert the PEM private key to the raw uncompressed public key:

```bash
openssl ec \
  -in removal-key.pem \
  -pubout \
  -conv_form uncompressed \
  -outform DER 2>/dev/null |
  tail -c 65 > removal-key.raw
```

Check the result:

```bash
wc -c removal-key.raw
```

It must report:

```text
65 removal-key.raw
```

Run the script with the raw file:

```bash
MLS_REMOVAL_KEY_FILE="$PWD/removal-key.raw" \
  bash ./mls_message_test.sh
```

The script calls `/v7/mls/public-keys`, reads the published removal key for
the selected scheme, and compares it with the base64 encoding of
`MLS_REMOVAL_KEY_FILE`. A mismatch means the key is from another deployment,
the wrong scheme was selected, the private PEM was supplied instead of the raw
public key, or the conversion was incorrect.

## API usage

### Internal Brig API

These requests require direct internal Brig access through
`MLS_BRIG_API_ROOT`:

```text
POST /i/users
POST /teams/{team-id}/invitations
GET  /i/teams/invitation-code
GET  /i/users/{user-id}/verification-code/login
```

The invitation request follows `create_users.sh`:

- It uses `Z-User: <owner-id>`.
- It does not use a bearer token.
- Its payload contains `email`, `name`, and `inviter_name`.
- The returned invitation code is passed to the member `POST /i/users` request
  as `team_code`.

Do not send the invitation request to the public `/v7/teams/...` endpoint with
only `Z-User`; that commonly returns `401`.

### Public nginz API

The following requests use `MLS_API_ROOT` and `MLS_API_VERSION`, normally
`https://nginz-https.<domain>/v7`:

```text
POST /verification-code/send
POST /login
POST /clients
POST /access?client_id={client-id}
PUT  /clients/{client-id}
GET  /mls/public-keys
POST /conversations
POST /mls/key-packages/self/{client-id}
POST /mls/key-packages/claim/{domain}/{user}?ciphersuite={suite}
POST /mls/commit-bundles
POST /mls/messages
```

The websocket uses the external endpoint:

```text
wss://nginz-ssl.<domain>/await?client=<member-client-id>
```

It authenticates with the member's bearer token.

## Pod command execution

In pod mode, commands are issued through `kubectl exec`, for example:

```text
kubectl -n <namespace> exec <pod> -- /bin/mls-test-cli ...
```

Commands that need stdin use `kubectl exec -i` before the pod name:

```text
kubectl -n <namespace> exec -i <pod> -- /bin/mls-test-cli ...
```

The script uses a separate stdin helper so `-i` is not interpreted as an
`mls-test-cli` argument. It uses this for the removal key, the welcome, MLS
messages, and file uploads.

Local input and output files are synchronized with
`MLS_CLI_WORK_DIR`. The MLS stores and intermediate group files are passed to
the CLI inside the pod. In local mode, set `MLS_CLI_POD=` and provide an
executable `MLS_TEST_CLI` instead.

## Flow

The script performs these operations:

1. Check local tools, the CLI pod, and the CLI executable.
2. Start a Brig port-forward when `MLS_BRIG_PORT_FORWARD=true`.
3. Select the key scheme from `MLS_CIPHERSUITE`.
4. Create the owner and team with internal Brig `POST /i/users`.
5. Invite the member through internal Brig and create the member with the
   invitation `team_code`.
6. Request verification codes, read them through internal Brig, and log both
   users in through public nginz.
7. Register a permanent client for each user.
8. Initialize each MLS client:

   ```text
   mls-test-cli init --ciphersuite 0x0002 -t basic <user>:<client>@<domain>
   mls-test-cli public-key
   ```

   The public keys are registered with `PUT /v7/clients/{client-id}`.
9. Verify the configured removal key against `GET /v7/mls/public-keys`.
10. Create and upload the member key package:

    ```text
    mls-test-cli key-package create --ciphersuite 0x0002
    ```

11. Create an MLS conversation with `POST /v7/conversations`.
12. Create the initial MLS group using the removal key on stdin:

    ```text
    mls-test-cli group create \
      --removal-key - \
      --group-out a-group-0 \
      --ciphersuite 0x0002 \
      <group-id>
    ```

13. Claim the member key package, add the member, and write the welcome,
    group-info, and updated group files:

    ```text
    mls-test-cli member add \
      --group a-group-0 \
      --welcome-out welcome \
      --group-info-out group-info \
      --group-out a-group-1 \
      member-key-package
    ```

14. Build and post the commit bundle containing the commit, group-info, and
    welcome.
15. Wait for the member's `conversation.mls-welcome` websocket event.
16. Initialize the member group from the welcome.
17. Create and post an MLS application message:

    ```text
    mls-test-cli message \
      --group-in a-group-1 \
      "<message>" \
      --group-out a-group-2
    ```

18. Wait for the `conversation.mls-message-add` websocket event and consume
    the message with the member CLI.
19. Alter the ciphertext and confirm the member rejects it with a decryption
    error.

## Cleanup

Cleanup is disabled by default:

```bash
MLS_CLEANUP=false
```

With `MLS_CLEANUP=true`, the script:

- Stops the Brig port-forward.
- Stops the websocket client and stdin feeder.
- Removes the websocket FIFO.
- Removes the generated local working directory when `MLS_WORK_DIR` was not
  supplied.
- Removes `MLS_CLI_WORK_DIR` from the CLI pod.

The current script does **not** call `delete_team.sh`; the owner, member, and
team remain in Wire. Delete them separately if required.

## Failure interpretation

### `published MLS removal key does not match`

`MLS_REMOVAL_KEY_FILE` is not the raw public key corresponding to the selected
scheme and deployment. Check the YAML path, base64 decoding, PEM conversion,
and the 65-byte size for `0x0002`.

### `EOF while parsing a value` from `mls-test-cli`

Usually an input file inside the pod is empty. Check that the local file is
nonempty and that stdin transfers use `kubectl exec -i`. Important files
include `member-key-package`, `a-group-0`, `welcome`, and `group-info`.

### `member was created in another team`

The invitation code was not used correctly, or the internal Brig invitation
request targeted the wrong team.

### HTTP `401` during invitation

The invitation was sent to the public nginz `/v7/teams/...` route or omitted
the `Z-User` header. Use the internal Brig route:

```text
POST /teams/{team-id}/invitations
Z-User: <owner-id>
```

### `could not start the MLS websocket`

Inspect the retained files:

```bash
cat "${MLS_WORK_DIR}/websocket.err"
cat "${MLS_WORK_DIR}/websocket.log"
```

Confirm that the websocket host is reachable, the member token is valid, and
`wscat` or `websocat` is installed. The script keeps websocket stdin open
through a FIFO because background `wscat` can otherwise exit on stdin EOF.

### `MLS_CLI_POD is not running`

Start or select a running pod:

```bash
kubectl get pods -n "${MLS_CLI_NAMESPACE}"
MLS_CLI_POD=debug-pod MLS_CLI_NAMESPACE=default \
  bash ./mls_message_test.sh
```

When cleanup is disabled, the local work directory and pod work directory are
retained to help inspect these failures.
