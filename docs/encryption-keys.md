# Encryption keys

zeroauthy seals every secret it stores: signing keys, client secrets,
connection and provider credentials, MFA secrets, TLS keys, Actions secrets
and the other values listed in `internal/keys/sealing_inventory.txt`. Since
Plan 45a they are sealed in a three-level hierarchy (D-0260):

```
root key (the server master key, or a key the tenant provides)
  └─ tenant master key (TMK), one active per tenant
       └─ data key, one per sealed value (AES-256-GCM)
```

A sealed value is an *envelope v2*: `{"v":2,"tmk":"<TMK id>","dek":…,"ct":…}`.
The data key is wrapped by the tenant master key, which is wrapped by the
root. Values sealed before 1.x Plan 45a are *envelope v1* (the data key
wrapped directly by the master key). They stay readable, and `zeroauthy keys
rewrap` converts them.

A tenant's master key is created with its first sealed value. Replicas read
the hierarchy from the database on every operation, so no replica keeps using
a key another replica has retired.

Storage plugins need the `key_hierarchy.v1` capability. Without it they stay
on envelope v1, and the encryption keys API answers `501` (LR45a-7).

## Rotating the server master key

The root's key ID is the first 16 hexadecimal characters of the SHA-256 of
the key (LR45a-1).

1. Generate a new key: `openssl rand -base64 32`.
2. Write the **old** key into a file, one base64 key per line, readable only
   by zeroauthy, and set `security.previous_master_keys_file`
   (`ZEROAUTHY_SECURITY__PREVIOUS_MASTER_KEYS_FILE`) to it.
3. Set `security.master_key_file` (or `security.master_key`) to the new key
   and restart every replica.
4. At startup zeroauthy rewraps each tenant master key under the new root. The
   rewrap runs online in batches, is guarded by compare-and-swap and is
   idempotent, so several replicas starting at once each rewrap a key at most
   once. It logs counts only.
5. Run `zeroauthy keys rewrap` once. It rewraps the hierarchy, converts the
   remaining v1 envelopes and destroys tenant master keys nothing uses any
   more. `zeroauthy keys status` prints how many keys and values each root
   still holds.
6. Remove the old key from the previous-keys file once `keys status` shows
   nothing under it, and after every v1 value held outside the database has
   expired (see the limits below).

If a tenant master key is wrapped by a root that is neither the current key
nor in the previous-keys file, zeroauthy refuses to start and names that root's
key ID (LR45a-2). Restore the missing key into the previous-keys file.

## Rekey a tenant

`POST /api/v2/keys/encryption/rekey` (scopes `create:encryption_keys` and
`update:encryption_keys`), or **Rekey** in the console under Security →
Encryption keys, creates a new tenant master key at once. Existing values move
to it in the background (the server sweeper continues an interrupted rekey).
The old master key is deactivated: it still opens values until they have
moved, and it is destroyed once nothing references it and 24 hours have passed
(LR45a-4).

## Customer-provided root keys (BYOK)

A tenant can replace the server root with its own key (LR45a-3). The tenant
master key is then wrapped by the customer key. The routes follow Auth0's
`/api/v2/keys/encryption` contract:

| Step | Request | Scope |
|---|---|---|
| 1. Create the key record | `POST /api/v2/keys/encryption` `{"type":"customer-provided-root-key"}` → state `pre-activation` | `create:encryption_keys` |
| 2. Get a wrapping key | `POST /api/v2/keys/encryption/{kid}/wrapping-key` → `public_key` (PEM, RSA-3072) and `algorithm` | `create:encryption_keys` |
| 3. Import | `POST /api/v2/keys/encryption/{kid}` `{"wrapped_key":"<base64>"}` → state `active` | `update:encryption_keys` |
| List, get | `GET /api/v2/keys/encryption`, `GET /api/v2/keys/encryption/{kid}` | `read:encryption_keys` |
| Remove | `DELETE /api/v2/keys/encryption/{kid}` | `delete:encryption_keys` |

**Wrapping (`CKM_RSA_AES_KEY_WRAP`):** generate a random AES-256 transport
key and encrypt it with the wrapping public key using RSA-OAEP with SHA-256
(MGF1-SHA-256, empty label). Then wrap your 32-byte key with the transport key
using AES key wrap with padding (RFC 5649). Concatenate the two (384 + 40 =
424 bytes), base64-encode the result and send it as `wrapped_key`. With
OpenSSL 3 or later (this recipe was checked with OpenSSL 4.1 against the import code):

```sh
openssl rand 32 > customer.key            # keep this safe: it is the root
openssl rand 32 > transport.key
openssl pkeyutl -encrypt -pubin -inkey wrapping.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 \
  -in transport.key -out part1.bin
openssl enc -id-aes256-wrap-pad -iv A65959A6 -K "$(xxd -p -c 64 transport.key)" \
  -in customer.key -out part2.bin
cat part1.bin part2.bin | base64 -w0 > wrapped_key.txt
shred -u transport.key part1.bin part2.bin
```

A tenant has one current customer key: another `create` answers `409` until
it is deleted. The console's import wizard reuses a pending key.

**Recovery warnings.**
- zeroauthy stores the customer key sealed under the server root, so the
  operator can still serve the tenant. This is a wrapping hierarchy, not
  isolation from someone who holds both the server root and the database.
- `DELETE` of the customer key rewraps the tenant master key under the server
  root first, then marks the customer key destroyed. The tenant's values stay
  readable (`TestDeleteCustomerKeyFallsBack`). Other key types answer `400`.
- Back up the database together with the master key file and the
  previous-keys file. A backup restored without the root its tenant master
  keys reference cannot be opened.

## Limits

- v1 values whose binding is not stored with them (some reset-continuation
  tickets, My Account enrollment bindings) cannot be converted in place:
  `keys rewrap` stops at them instead of guessing. They expire on their own;
  run it again afterwards.
- Values held outside the database (cookies, transaction state in browsers)
  are not counted. Keep previous roots configured until those have expired
  (most last minutes; refresh tokens and sessions are stored in the database).
- A single stored record over 1 MiB fails the rewrap batch with an error
  instead of being skipped.
- An external KMS as root is not supported (ruling §9.4, a later plan).
