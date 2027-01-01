# Confirming superadmin actions with the key of a phone

Superadmin actions need a person, and the API key a phone holds is an administrator at most. Instead of sending the
password with every action (impossible with a second factor), the app signs each action with a key that never leaves
the phone and that Android opens only for a fingerprint.

## Enrolment (once per phone and Sentinel)

`POST /api/me/phone-keys` with `username`, `password`, `code` (TOTP, where the account has it), `public_key`
(EC P-256, SPKI, base64) and `name`, and optionally `replaces`. A full sign-in of that person, nothing else is accepted: no API key, no session.
Failures count like failed sign-ins. Only admins and superadmins, at most 5 keys each.

`replaces` is the id of the key this phone had at this Sentinel (kept by the application until the new one is there). It
is removed when the new key is accepted; an id of another account or an unknown one is ignored. When the account already
has 5 keys, the oldest one that never signed anything is removed to make room; 409 `too_many` only when all 5 are in use.
Each removal is in the audit log.

The app makes the key in Android Keystore (StrongBox where there is one): sign only, a strong biometric for every
signature, gone when a new fingerprint is added. **The server does not verify this** (no key attestation): it trusts
whoever passed the full sign-in to have registered a key of their own phone.

## Signing an action

1. `POST /api/me/phone-keys/challenge` `{key_id}` -> `{nonce, expires}` (60 s, single use, 30 per minute per address; 5 open per key and
   address, so requests from elsewhere do not push out those of the phone).
2. The app signs (ECDSA, SHA-256) these lines, joined by `\n`:
   `sentinel-phone-v1`, method, path (no query), SHA-256 hex of the body, nonce, expires, key id.
3. The request carries `X-Phone-Key`, `X-Phone-Nonce`, `X-Phone-Expires`, `X-Phone-Signature` (base64 DER).

A request with `X-Phone-Signature` is judged by the signature alone; an API key, cookie or password sent along is
ignored and a bad signature never falls back to them. The nonce is spent by the first try, whatever its outcome.

Accepted **only** for these (body at most 4 KB, no query; `ROUTES` in `sentinel/phone_keys.py`):

| What | Routes |
|---|---|
| Machines | `POST /api/agents/approve`, `/delete`, `/ignore_offline` |
| Own web sessions | `GET /api/me/sessions`, `DELETE /api/me/sessions/<id>` |
| API keys (never created) | `GET /api/apikeys`, `DELETE /api/apikeys/<id>` — own ones, a superadmin all, as in the web |
| Own phones with the application | `GET /api/me/phones`, `POST .../<id>/test`, `DELETE .../<id>` |
| Test of a personal notification | `POST /api/me/notify/test` |
| Backups (superadmin) | `GET /api/backups`, `POST /api/backups` — no download, restore or delete |
| Wall displays | `GET /api/dashboard/displays`, `PUT .../<id>`; removal is that of its API key |

A `GET` or `DELETE` without `Content-Length` is signed as an empty body.

The request then has the account's rights **of that moment** (role, limits of the user, IP whitelist). Refused answers
are 403: `phone_key_unknown` (enrol again), `phone_signature`, `phone_route`; 429 after 10 failures in 10 minutes from the same
address with the same key id (unknown ids share one count).

## Revocation

* By the person or a superadmin: web interface (2FA window) or `GET` / `DELETE /api/me/phone-keys[/<id>]`.
* By itself: all keys of an account are removed when its second factor is turned on, off or set up again, when a local
  account is disabled or deleted or gets a new password, and for accounts of `config.yaml` when it is read with another
  password or name. A key whose account lost its role stops working and is removed at its next use.
* LDAP accounts: a password change in the directory cannot be seen (as with API keys). Disable the account in Sentinel's
  role lists or remove its keys.

Audit log: `phone_key_add`, `phone_key_delete`, `phone_key_use` (route, and the machine where there is one).

An app without this, and a Sentinel without this, work as before (password).
