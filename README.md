# Pli

Pli sends a secret (a password, a `.env` file, an API key) through a link that works once. The browser encrypts the text with [age](https://age-encryption.org) before it leaves the page. The server stores the ciphertext and never receives the key: it sits in the link fragment (`/s/<id>#<key>`), which browsers do not send.

Anyone can create a link, within limits. Team members log in through OpenID Connect to get longer expirations, labels, read receipts by mail and a list of their shares.

Everything Pli encrypts can be decrypted with the standard `age` tool, without Pli. See [Reading a secret without a browser](#reading-a-secret-without-a-browser).

What the server can and cannot see is in [SECURITY.md](SECURITY.md).

## Build

You need Rust (stable), the `wasm32-unknown-unknown` target and [wasm-pack](https://rustwasm.github.io/wasm-pack/).

```sh
rustup target add wasm32-unknown-unknown
make wasm
cargo build --release -p pli-server
```

`make wasm` writes the encryption module to `crates/pli-server/static/pkg`. The server needs the whole `static` folder at run time: copy it next to the binary and point `PLI_ASSETS` at it.

For local work, `make run` builds the module and starts the server on `http://127.0.0.1:3000`. `make ci` runs formatting, clippy and the tests.

The `Dockerfile` builds both into one image. It listens on `0.0.0.0:3000` and keeps its database in `/data/pli.db`, so mount a volume there:

```sh
docker build -t pli .
docker run -p 3000:3000 -v pli:/data -e PLI_ABUSE_CONTACT=abuse@example.com pli
```

## Configuration

All settings are environment variables. A blank value counts as unset. The server checks them at start and refuses to run when a required variable is missing, or when one is set without the variable it depends on. The error names the variable. Malformed values are refused too.

### Core

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_ADDRESS` | `127.0.0.1:3000` | Address and port the public listener binds to. |
| `PLI_DATABASE` | `pli.db` | Path of the SQLite database. Created on first start. |
| `PLI_ASSETS` | the `static` folder of the source tree | Folder served under `/assets`, with the built `pkg`. |
| `PLI_NAME` | `Pli` | Name shown in the page title and the header. |
| `PLI_DEFAULT_LANGUAGE` | `fr` | `fr` or `en`. Used when the browser asks for neither. |
| `PLI_PUBLIC_URL` | none | Public base URL, without a trailing slash, such as `https://vault.example.com`. Required with OIDC. |
| `PLI_DUMP_WARNING` | a generic text | Warning shown when a member picks a `.sql` file or a dump archive, in place of the built-in text in both languages. |

### Anonymous sharing

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_ANONYMOUS` | `on` | `off` refuses anonymous shares (403). Team members are not affected. |
| `PLI_ABUSE_CONTACT` | none | Address shown in the footer of every page. Required while `PLI_ANONYMOUS` is `on`. |
| `PLI_ANONYMOUS_PER_HOUR` | `20` | Anonymous shares one address may create per sliding hour. Beyond that: 429. |
| `PLI_ANONYMOUS_TEXT_BYTES` | `10240` | Largest anonymous text, in bytes. The server only sees ciphertext, so it allows 2 KiB more for the age envelope. Beyond that: 413. |
| `PLI_ANONYMOUS_FILE_BYTES` | `10485760` | Largest anonymous file, in bytes (10 MiB). An anonymous file goes up in a single part whose size is announced first and signed into the upload URL, so the bucket refuses anything else. Beyond that: 413. |
| `PLI_ANONYMOUS_BYTES_PER_HOUR` | `104857600` | Bytes one address may send anonymously per sliding hour (100 MiB), texts and files together. Beyond that: 429. |
| `PLI_ANONYMOUS_STORED_BYTES` | `2147483648` | Space all anonymous shares may take at once (2 GiB): files in the bucket, counted from their announced size until the purge deletes them, and texts in the database, until they are read or expire. Beyond that, anonymous shares are refused with 507; team members are not affected. |
| `PLI_CLIENT_IP_HEADER` | none | Header your reverse proxy sets with the client address, such as `x-forwarded-for`. Without it, every client is counted under the proxy's address. |

The per-address quota reads the last value of `PLI_CLIENT_IP_HEADER`, the one your proxy appended. Values on the left come from the client and can be forged. This holds only if:

- the server cannot be reached except through that proxy, otherwise anyone can set the header;
- there is a single proxy in front, because behind two proxies the last value is the inner proxy's address and every client shares one quota.

IPv6 clients are counted per `/64`. The counter lives in memory: it resets on restart and is not shared between instances.

### Team login (OIDC)

Setting `PLI_OIDC_ISSUER` turns on team login. Without it, the instance is anonymous only and `/auth/*`, `/shares`, `/key`, `/requests` and `/api/oidc` do not exist.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_OIDC_ISSUER` | none | Issuer URL, used for discovery. |
| `PLI_OIDC_CLIENT_ID` | none | Required with the issuer. |
| `PLI_OIDC_CLIENT_SECRET` | none | Leave unset for a public client. |
| `PLI_OIDC_GROUP` | none | Required with the issuer. Only accounts in this group are team members; anyone else stays anonymous. |
| `PLI_OIDC_ADMIN_GROUP` | none | Members of this group can delete any share by its id from the "My shares" page. |
| `PLI_RESCUE_KEY` | none | Required with the issuer. The team's rescue public key (`age1pq1…`). Every drop is encrypted for the member who asked for it and for this key, so the team can still read it if the member loses their key. Keep the private half offline, for example in a password manager. |

Generate the rescue key with `age-keygen -pq` (age 1.3 or later) and give Pli only the public key it prints.

Register `PLI_PUBLIC_URL` followed by `/auth/callback` as the redirect URI. Pli asks for the `openid`, `profile` and `email` scopes and reads group membership from a `groups` claim in the userinfo response. That claim name cannot be changed yet. Session cookies are marked `Secure` when `PLI_PUBLIC_URL` starts with `https://`.

`pli login` reuses the same client through the device authorization grant (RFC 8628), so the client must be public. It finds the issuer and client id at `/api/oidc`. On the provider, allow the device code and refresh token grants for the client and map the `offline_access` scope, or the session ends when the first access token expires. With Authentik, also set a device code flow on the brand.

The API accepts a `Bearer` access token only if it is a JWT whose `aud` or `azp` claim is the client id, so the provider must issue JWT access tokens. Authentik does by default.

### Mail

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_SMTP_URL` | none | Turns on read receipts and expiry notices. |
| `PLI_MAIL_FROM` | none | Sender address, such as `Pli <pli@example.com>`. Required with `PLI_SMTP_URL`. |

The URL follows [lettre's format](https://docs.rs/lettre/latest/lettre/transport/smtp/struct.AsyncSmtpTransport.html#method.from_url): `smtps://user:pass@host` for SMTP over TLS, `smtp://user:pass@host:587?tls=required` for STARTTLS. A plain `smtp://host:587` sends everything unencrypted, which is fine only for a relay on the same private network. Mails go to the address in the member's userinfo and never contain the secret or its link.

### Files

Setting `PLI_S3_ENDPOINT` lets team members share files of up to 5 GB, and anonymous visitors files of up to 10 MiB when anonymous sharing is on. The browser encrypts the file and its name, then uploads the ciphertext straight to the bucket as a multipart upload, one 16 MiB part at a time through presigned URLs: the file never passes through Pli. If the connection drops, the page retries the part it was sending and carries on, as long as it stays open. Pli then checks the parts and their total size with the bucket before completing the upload, and refuses anything over 5 GB.

A file link allows 3 downloads until it expires, or a single one when the file was sent anonymously. An anonymous file is encrypted whole in the page, which announces its exact size; Pli signs that size into the URL of its only part. Each click on Download uses one, and the server answers with a download URL valid for 60 seconds. A Service Worker decrypts the download as it arrives and hands it to the browser as an ordinary file, so memory stays flat whatever the size; the page must stay open until it ends. Without a Service Worker (some private windows, older browsers), the page decrypts in memory up to 500 MB and points to a recent browser or `pli get` beyond that. Once the last URL has lapsed, or the link has expired, the purge deletes the object, or abandons an upload that never finished.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_S3_ENDPOINT` | none | S3 endpoint, such as `https://s3.gra.io.cloud.ovh.net`. Pli uses path-style URLs. |
| `PLI_S3_BUCKET` | none | Required with the endpoint. Give Pli a bucket of its own. |
| `PLI_S3_REGION` | none | Required with the endpoint, such as `gra`. |
| `PLI_S3_ACCESS_KEY` | none | Required with the endpoint. |
| `PLI_S3_SECRET_KEY` | none | Required with the endpoint. |

The bucket needs:

- credentials that can read, write and delete in this bucket and nowhere else;
- versioning off, or a deleted file survives as an old version;
- a CORS rule that lets `PLI_PUBLIC_URL` send `GET` and `PUT`;
- a lifecycle rule that deletes objects and abandons unfinished multipart uploads after 8 days, as a safety net behind the purge (the longest expiry is a week).

```json
{"CORSRules": [{"AllowedOrigins": ["https://vault.example.com"], "AllowedMethods": ["GET", "PUT"], "AllowedHeaders": ["*"], "MaxAgeSeconds": 3600}]}
```

```json
{"Rules": [{"ID": "pli-safety-net", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 8}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 8}}]}
```

Apply them with `aws s3api put-bucket-cors` and `aws s3api put-bucket-lifecycle-configuration`, pointing `--endpoint-url` at your provider. Pli adds the endpoint's origin to its `connect-src` policy on its own.

For local work, [SeaweedFS](https://github.com/seaweedfs/seaweedfs) checks signatures and answers CORS for any origin:

```sh
echo '{"identities":[{"name":"pli","credentials":[{"accessKey":"pli","secretKey":"pli-local-secret"}],"actions":["Admin","Read","Write","List"]}]}' > /tmp/pli-s3.json
docker run -d --name pli-s3 -p 8333:8333 -v /tmp/pli-s3.json:/etc/pli-s3.json chrislusf/seaweedfs server -s3 -s3.config=/etc/pli-s3.json
docker exec pli-s3 sh -c 'echo "s3.bucket.create -name pli-files" | weed shell'
PLI_S3_ENDPOINT=http://localhost:8333 PLI_S3_BUCKET=pli-files PLI_S3_REGION=us-east-1 \
  PLI_S3_ACCESS_KEY=pli PLI_S3_SECRET_KEY=pli-local-secret make run
```

### Monitoring

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLI_METRICS_ADDRESS` | none | Opens a second listener, such as `0.0.0.0:9100`, that serves Prometheus counters on `GET /metrics`. Keep it off the public network. |
| `PLI_SENTRY_DSN` | none | Sends errors and panics to Sentry. Without it nothing is sent, even if `SENTRY_DSN` is set. |

Counters: `pli_secrets_created_total{origin="team"|"anonymous"}`, `pli_secrets_read_total`, `pli_secrets_expired_total`, `pli_anonymous_bytes_total`, `pli_drops_received_total`. They reset on restart.

## Example deployment

One server, the binary in `/opt/pli`, nginx in front with TLS. Pli has no backup and needs none: losing the database loses the shares still waiting (a week at most) and the journal. Keep `/var/lib/pli` out of backups and snapshots, or a copy of the ciphertext outlives its deletion.

`/etc/pli.env`:

```sh
PLI_ADDRESS=127.0.0.1:3000
PLI_DATABASE=/var/lib/pli/pli.db
PLI_ASSETS=/opt/pli/static
PLI_NAME=Example Vault
PLI_DEFAULT_LANGUAGE=en
PLI_PUBLIC_URL=https://vault.example.com
PLI_ABUSE_CONTACT=abuse@example.com
PLI_CLIENT_IP_HEADER=x-forwarded-for
PLI_OIDC_ISSUER=https://id.example.com/application/o/pli/
PLI_OIDC_CLIENT_ID=pli
PLI_OIDC_CLIENT_SECRET=change-me
PLI_OIDC_GROUP=pli-team
PLI_OIDC_ADMIN_GROUP=pli-admins
PLI_RESCUE_KEY=age1pq1...
PLI_SMTP_URL=smtps://pli:change-me@smtp.example.com
PLI_MAIL_FROM=Example Vault <vault@example.com>
PLI_METRICS_ADDRESS=127.0.0.1:9100
```

`/etc/systemd/system/pli.service`:

```ini
[Unit]
Description=Pli
After=network-online.target

[Service]
EnvironmentFile=/etc/pli.env
ExecStart=/opt/pli/pli-server
DynamicUser=yes
StateDirectory=pli
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

nginx, inside the `server` block for `vault.example.com`:

```nginx
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Pli sets its own security headers (CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on pages and API). The proxy does not need to add them.

## Command line

`pli` sends and reads links from a terminal, with the same encryption as the browser. Binaries for Linux and macOS are attached to each release, or build it with `cargo build --release -p pli-cli`.

```sh
export PLI_SERVER=https://vault.example.com
pli send .env                     # prints a one-time link
echo 'hunter2' | pli send --expires 1d --passphrase
pli get 'https://vault.example.com/s/<id>#<key>' -o .env
```

Without `pli login`, `pli send` creates an anonymous text share, so the server's anonymous limits apply (10 KB by default), and a file is sent as text. `--passphrase` asks for the passphrase on the terminal, never as an argument. `pli get` reads text and file shares and decrypts files as they download, so a 5 GB file does not need 5 GB of memory. It writes to standard output, where a download cut halfway leaves what was already decrypted. With `-o`, the file only appears once it is complete, readable by you alone.

Team members log in once and then send and ask as themselves:

```sh
pli login --server https://vault.example.com  # prints an address and a code to confirm in the browser
pli send dump.sql.gz --expires 1w # a file of up to 5 GB, sent in 16 MiB parts
pli request "FTP access"          # prints the drop link to send to a client
pli import-key backup.age         # the key backup exported to your password manager
pli get 'https://vault.example.com/d/<id>' -o access.txt
pli logout
```

`pli login` remembers the server in `~/.config/pli/server`, so later commands need neither `--server` nor `PLI_SERVER`. The session is kept in the system keychain, never in a plain file: Keychain on macOS, Secret Service on a Linux desktop. On a Linux server without Secret Service, such as over SSH, it goes to the kernel keyring instead, which keeps it across logins but not across reboots: run `pli login` again after one. A member's text and file shares get read receipts like those sent from the browser. `pli import-key` checks the backup with its passphrase and keeps it, still encrypted, in `~/.config/pli/key.age`. Reading a drop asks for that passphrase again. A member key is only created in the browser, on the "My key" page.

## Reading a secret without a browser

A link looks like `https://vault.example.com/s/<id>#<key>`, or `#p.<key>` when a passphrase protects it. Put the key (the part after `#`, or after `#p.`) in a file:

```sh
printf '%s' 'AGE-SECRET-KEY-PQ-1...' > key.txt
```

Reading a secret destroys it on the server, so keep the downloaded file until you have decrypted it.

Without a passphrase:

```sh
curl -X POST https://vault.example.com/api/secrets/<id>/reveal -o secret.age
age -d -i key.txt secret.age
```

With a passphrase, the server first checks a token derived from the key and the passphrase (HMAC-SHA256), then you decrypt two layers: the link key, then the passphrase. The second `age` asks for the passphrase on the terminal.

```sh
PASSPHRASE='the passphrase'
curl -X POST https://vault.example.com/api/secrets/<id>/reveal -o secret.age \
  --data "$(printf '%s' "$PASSPHRASE" | openssl dgst -sha256 -hmac "$(cat key.txt)" -r | cut -d' ' -f1)"
age -d -i key.txt secret.age | age -d
```

In a script, `age -d -j batchpass` reads the passphrase from the `AGE_PASSPHRASE` variable instead of the terminal. A wrong passphrase gets a 403 and the secret stays. The fifth wrong one destroys it (410). Pli uses post-quantum age keys (`AGE-SECRET-KEY-PQ-1...`): you need an `age` release that supports them. These commands were checked with age 1.4.

## License

MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
