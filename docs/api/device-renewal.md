# Device certificate renewal handoff

This HTTPS protocol hands staged device certificates to an existing authorized
device. It does not activate daemon trust or assert a working VPN session.
Private keys never leave the device. Administrator cookies, INIT_TOKEN and a public
device UUID alone do not authenticate the device. Current internal device keys and
CSR keys use P-256; proofs use ECDSA with SHA-256 and standard base64-encoded DER
signatures. The client must verify the management HTTPS chain and hostname.

All endpoints are POST with `Content-Type: application/json`, beneath
`/api/devices/DEVICE_UUID/renewal/`. Responses use `Cache-Control: no-store`.

## Challenge

POST `challenge/` with `{"intent":"fetch"}`, `{"intent":"csr"}` or
`{"intent":"ack"}`. The response includes `challenge_id`, `nonce`, `device_id`
and `expires_at`. Challenges last five minutes and bind the selected operation and
device. Nonces are generated randomly, stored only as hashes and consumed after
successful current-key authentication, even if subsequent staging fails.

Get a fresh challenge for each operation. Limits are 60 requests per minute per
device and 512 per minute globally across challenge/exchange, with at most eight
unused challenges per device. Expired challenge rows are transient and discarded;
credential generations, revocations and audit history are retained.

## Signed request format

The operation body includes `challenge_id` and `nonce` from the challenge plus the
operation fields below. The proof payload is UTF-8 bytes formed by:

```python
values = {k: v for k, v in body.items()
          if k not in ("signature", "installation_signature")}
payload = b"ianitores-device-renewal-v1\n" + json.dumps(
    {"device_id": str(device_uuid), "intent": intent, "request": values},
    sort_keys=True, separators=(",", ":"), ensure_ascii=True,
).encode("utf-8")
```

Sign `payload` with the current device private key and place its standard base64
DER signature in `signature`. Unknown body fields are rejected. The request binds
the device, intent, nonce and complete operation content, including any CSR or
target generation; signatures cannot be moved to another device/operation.

The current certificate and its issuer must be valid and unrevoked, the VPN user
enabled and still granted access, the instance active and assigned daemon unrevoked.
Expired, corrupt or revoked identities do not gain any bootstrap fallback.

## Fetch certificate-only renewal

POST `fetch/` with `challenge_id`, `nonce` and `signature`. The scheduler or an
administrator must already have staged a usable replacement. The response contains:

| Field | Meaning |
| --- | --- |
| `generation` | Opaque DB generation identifier for this device only |
| `certificate` | PEM device certificate, public material only |
| `chain` | PEM issuer chain, public material only |
| `status` | `awaiting-installation`, or existing `installation-reported` |
| `runtime_activation` | `unconfirmed` until the later runtime rollout workflow |

For automatic certificate-only refresh the public key is unchanged. Update the
existing profile's `<cert>` and required `<ca>` blocks, retaining the device's
private key and other profile configuration. Do not invent a private key from the
response or assume that a new CA has already reached the daemon.

## Request a new device key with a CSR

Generate a new P-256 key locally and retain it. Create a PEM CSR signed by that new
key. POST `csr/` with `challenge_id`, `nonce`, `csr` and the current-key `signature`
over the entire canonical request. The CSR signature proves possession of the new
key; the existing-key signature authorizes this device's change.

Identity subject, SANs, issuing CA and client-auth purpose are enforced from the
managed device record. Client-selected CSR subjects/extensions cannot grant another
identity or additional privileges. The signed target retains the existing device
identity and uses the new public key; the server stores no replacement private key.
Repeated requests with the same base/public key reuse the pending target.

Unacknowledged standalone renewal can be replaced by a CSR operation. A pending CA
trust rollout or already reported installation must be resolved first; it is not
silently cancelled. The response format matches `fetch/`. Replace the local profile's
key only with the locally retained key corresponding to that returned certificate.

## Report installation

POST `ack/` with `challenge_id`, `nonce`, integer `generation`, `signature` and
`installation_signature`. Both signatures cover the same canonical payload above.
The first uses the currently configured device key; the second uses the returned
target certificate's key. For same-key refresh both use the same key.

The server stores the device participant's reported generation/time after checking
both proofs. This records a client installation report and target-key possession;
it does not prove a live VPN session or that every consumer has installed new trust.
The operational certificate/confirmed runtime pointer is not changed by this API.
An acknowledged operation cannot be silently cancelled.

The lifecycle worker subsequently waits for the relevant daemon's applied VPN
revision before switching and retiring the old issuer. Unreported devices block a
routine CA transition until its deadline; emergency replacement requires explicit
client profile recovery. Updating server PKI restarts that instance's OpenVPN
process and can disconnect clients. A reported installation is not a live-session
observation.

## Failure responses

| Status | Meaning |
| --- | --- |
| 400 | Unsupported intent or request bounds; use direct HTTPS |
| 403 | Invalid/expired/replayed challenge or proof, or identity no longer authorized |
| 409 | No usable pending certificate, unusable CSR, issuer rollout needed, or installation conflict |
| 429 | Rate/challenge bound reached; retry later |

API errors are generic and never include CSR, signature, nonce, key or DB exception
contents. Normal management HTTPS redirect policy applies to cleartext requests.
Use explicit administrator recovery/new profile issuance if the current identity
has expired; INIT_TOKEN cannot recover a device or provisioned daemon.
