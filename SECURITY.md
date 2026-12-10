# Security

Pli is built so that the server never holds what it would need to read a secret. This page lists what an instance does see, what it never sees, and the attacks Pli does not stop. If you run an instance, read it before you send anyone a link.

## Reporting a vulnerability

Use the "Report a vulnerability" button in this repository's Security tab. Please do not open a public issue.

## How a secret travels

The browser generates a fresh post-quantum age identity (ML-KEM-768 + X25519) for each secret, encrypts the text to it, and sends only the ciphertext. The secret key goes in the link fragment (`/s/<id>#<key>`). Browsers never send the fragment to a server, not even in the `Referer` header. Pli also sets `Referrer-Policy: no-referrer`, so the share id does not leak to other sites either.

Opening a link does not touch the API. The ciphertext is fetched, and deleted in the same transaction, only when the recipient clicks the reveal button, which sends a POST. Link scanners in mail and chat tools follow URLs with GET requests, so opening the link on their side does not consume the secret.

A file shared by a team member travels the same way, with its own identity. The browser encrypts the file and its name to it, sends the encrypted name to Pli and uploads the encrypted file straight to the object storage bucket in parts, through presigned URLs. Only the page holding the upload token Pli returned at creation can ask for those URLs or complete the upload; Pli keeps a hash of the token, not the token. Each click on Download uses one of 3 downloads and gets a download URL valid for 60 seconds. The page hands the link key to its Service Worker with `postMessage`, never in a URL, so a request that misses the Service Worker reaches the server without the key. File links have no passphrase yet.

With a passphrase, the text is first encrypted with the passphrase (age's scrypt), then to the link key. The server stores only the outer layer. Reading needs both the link and the passphrase.

## What the server sees

- The ciphertext of each secret, until it is read, expires or is destroyed. Its size, and its expiry date.
- For a protected secret, a verifier: SHA-256 of an HMAC-SHA256 token computed from the link key and the passphrase. It lets the server count wrong passphrases (the fifth destroys the secret) without learning the passphrase.
- For a file: its encrypted name, its expiry date and how many downloads remain. The bucket holds the encrypted file and sees its size. Neither sees the name in clear.
- The IP address of anonymous creators, kept in memory to enforce the per-address quota. Entries older than an hour are dropped at the next anonymous share, so one can stay longer on a quiet instance. Pli does not write it to the database or to its logs. Your reverse proxy may log it.
- For a team member: the OIDC subject, mail address and admin flag, kept for the session (12 hours). The session token itself is stored as a SHA-256 hash.
- For each team share, a journal: creator, mail address, optional label, language, creation and expiry dates, and whether and when it was read, destroyed or expired. The journal is deleted 90 days after creation.

## What the server never sees

- The content of a secret.
- The link key.
- The passphrase.
- Members' private keys. Incoming deposits, which use them, are not built yet; the server will only ever hold members' public keys.

## What Pli does not protect against

- **A compromised device.** Malware or a hostile extension in the sender's or the recipient's browser sees the text in clear.
- **An intercepted link without a passphrase.** Whoever opens it first reads the secret. The real recipient then finds it gone, and a team member gets a read receipt when mail is configured, so the leak is visible but not prevented. Add a passphrase and send it by another channel when the link travels through mail or chat.
- **A compromised server.** An attacker who controls the server can serve a modified page or WASM module that sends the next secrets, or their keys, elsewhere. Every web-based encryption tool has this limit. Secrets already read or expired are not exposed. The `pli` command line tool, once built, will carry its own encryption code and will not have this weakness.
- **The database and a link key together.** Someone holding both can test passphrases offline at SHA-256 speed, without paying scrypt's cost. The link alone gives only five online attempts. This is one more reason to keep the database out of backups.

## Deletion on disk

A deleted secret must not survive in a file on the server. Pli opens SQLite with two settings for that:

- `secure_delete = ON`: SQLite overwrites freed pages with zeros, so deleted ciphertext does not linger in the database file.
- `journal_mode = MEMORY`: the rollback journal stays in memory. A journal on disk would hold a copy of the pages a transaction changes, ciphertext included, after the secret is gone.

The cost of the in-memory journal: if the process or the machine stops in the middle of a transaction, the database can be corrupted. We accept that. The database holds only short-lived shares and a 90-day journal, and losing it is already part of the design.

These settings work at the SQLite level. They cannot reach blocks that the storage layer keeps on its own: copy-on-write filesystems, volume snapshots, SSD wear levelling, or backups. Keep the database out of backups and snapshots.

Expired secrets are deleted by a purge that runs every minute.

The same purge deletes files from the bucket. What the provider keeps after a delete is out of Pli's reach: leave versioning off on the bucket and keep it out of replication and backups.

## Known limits

- Admin rights are read at login and kept for the whole session. Removing someone from the admin group takes effect at their next login, up to 12 hours later.
- API calls with a `Bearer` token are checked against the provider's userinfo endpoint on every request. Before that, Pli reads the token's `aud` and `azp` claims without checking the signature, and refuses it unless one of them is the client id; userinfo then rejects a forged or altered token.
- `/auth/logout` answers a GET, so another site can log a member out.
- The anonymous quota trusts the last value of the configured client IP header. It is only sound when the server is reachable through a single trusted proxy. See the README.
- Error reports sent to Sentry have share ids, tokens and verifiers replaced by `[redacted]`, but stack traces and host details are sent as they are, and a mail delivery error may quote the recipient's address.
- A download URL can be fetched again by whoever received it, until it lapses 60 seconds later. It goes only to the browser that clicked Download, never into the link.
- The upload URL stays valid 15 minutes. A member who still holds it can replace the file during that time.
- A panic message is also printed to stderr by Rust's default hook, without redaction.
