# What a client says about itself

The Devices window (tab Add-ons) lists the clients of a Sentinel. Keys, displays, phones of notifications and signing
keys are known to the server. The version of an application and the watch are not: the client says them.

## `POST /api/clients/self`

Authentication: the client's own API key (`X-API-Key`), or the sign-in of the person (Basic, or a web session with CSRF
token) for a client without a key. Not the key of a display (it has `X-Dashboard-Version`), not the shared client key.
`Content-Type: application/json`, at most 4096 bytes, with a `Content-Length`.

```
POST /api/clients/self
X-API-Key: <the key of this phone>
X-Requested-With: XMLHttpRequest
Content-Type: application/json

{
  "client": "app",
  "version": "2027.01.002",
  "device_id": "<the id the app sends as X-Device-ID>",
  "name": "Pixel 8",
  "platform": "Android 15",
  "notify_device": "<id of this phone at sentinel-notify>",
  "phone_key": "<id of its signing key at this Sentinel>",
  "watches": [{"name": "Galaxy Watch5", "version": "2027.01.001", "app": true}]
}
```

| Field | Meaning |
|---|---|
| `client` | required: `app`, `beacon`, `console` or `other` |
| `version` | up to 40 of `0-9 A-Z a-z . ~ + _ -` |
| `device_id` | required without an API key; letters, digits, `_ . : -`, up to 64 |
| `name`, `platform` | text, cut at 60 characters |
| `notify_device`, `phone_key` | optional; they join the rows of one phone (only those of the same person) |
| `watches` | at most 4, `{name, version, app}`; `app: false` = paired watch without the Sentinel app. Leave the field out when the watch cannot be asked (what was known stays); `[]` means there is none |

Unknown fields are ignored. Answer: `200 {"status": "ok", "again_after_s": 21600}`; `400 {"error": "bad value: <field>"}`,
`401`/`403`, `413`. A server without this feature answers 404: do not repeat until the next start.

Send it after signing in, after an update of the app or of the watch, and then at most every `again_after_s` seconds,
to each Sentinel with that Sentinel's own `notify_device` and `phone_key`. Never put a secret or an address in a field.

## User-Agent

Beacon and the console need no request: `User-Agent: sentinel-beacon/<version>` or `sentinel-console/<version>` on the
requests they make with their API key is enough (`sentinel-app/<version>` works the same).

A client that stops reporting is shown as silent. It never makes a finding.
