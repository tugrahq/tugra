# Phone verification by text message

Tugra can check that a user holds a phone number. The user adds the number on the account page, Tugra sends a code of six digits by text message, and the user types it. The number then counts as verified, and applications that ask for the `phone` scope get it as the claims `phone_number` and `phone_number_verified`.

Tugra sends no text message itself. It posts a small JSON body to a web address that you run, the **webhook**, and your receiver passes the text on to a provider such as Twilio. Without a webhook the feature is off: the account page has no phone section, and the management API refuses to send codes.

What this is not: the code is no second factor and no way to recover an account. Text messages can be intercepted and numbers can be taken over (SIM swapping), so [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) treats them as a weak means of authentication. The number is a verified contact detail and a claim for your applications, nothing more. A tenant cannot require a verified number, and a number does not appear on the sign-in pages.

## Set up the webhook

The webhook belongs to the installation, so only the system realm sets it. It needs a system administrator's token with `tugra:settings:write`.

```sh
curl -X PUT "$TUGRA/api/v1/tenants/system/sms" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"webhook_url": "https://sms.example.com/tugra", "secret": "a long random secret of your own"}'
```

- `webhook_url` must be `https`, with no user name, password or fragment. Tugra sends it through the same guarded client as every other address that an administrator supplies: a host that resolves to a private, loopback or link-local address is refused when a message is sent. If the receiver lives inside your network, list it in `TUGRA_OUTBOUND_ALLOWED_HOSTS` (see [Installation](../installation.md)).
- `secret` is 16 to 256 characters. Tugra stores it encrypted with the encryption key, never returns it, and never writes it to a log or an audit event. Leave it out of a later `PUT` to keep the stored one.
- `GET .../sms` reads the address and `secret_set`. `DELETE .../sms` turns the feature off. `POST .../sms/test` with `{"to": "+90 555 123 45 67"}` sends one test message and answers `204`, or `422 sms_failed`.

## What the webhook receives

Tugra sends `POST` with `Content-Type: application/json`:

```json
{"to": "+905551234567", "text": "Acme: your code is 482 913. It works for 10 minutes.", "tenant": "acme", "request_id": "5f0c2b9e..."}
```

`to` is the number in E.164 form. `request_id` is the same for every attempt of one message, so a receiver can drop a duplicate. Answer with any `2xx` status once you accepted the message. Tugra ignores the body of the answer.

The header `Tugra-Signature` holds `t=<unix seconds>,v1=<hex>`. `v1` is the HMAC-SHA-256, under your secret, of the text `<t>.<body>` with the raw body. To check it, compute the same value, compare it in constant time, and refuse a `t` that is more than a few minutes away from your clock.

## Queue and retries

A message is not sent during the request of the user. It waits in a queue in the database, encrypted, and every replica sends from it. A message that fails (a network error, a refused address, or a status that is not `2xx`) is tried again after 5 seconds, 30 seconds, 2 minutes and 5 minutes, then given up. It is never sent after its code has expired, which is after 10 minutes. The queued messages of a user are dropped when the user is suspended or deleted, and when the number changes. Failures are logged without the number and the text, and counted in `tugra_sms_total{outcome}`.

## Limits

A code lives 10 minutes, works once, and is stored only as a keyed hash. After 5 wrong tries the code is discarded and the user asks for a new one. Sending is limited so that nobody can use your provider account to send messages to others:

| | Per hour | Per day |
|---|---|---|
| User | 3 | 10 |
| Number | 3 | 10 |
| IP address | 10 | 30 |
| Tenant | 300 | 1,000 |

Tries to type a code are limited to 20 per hour and user.

A number can be verified by one user of a tenant at a time. Users cannot tell whether a number belongs to someone else: asking for a code gives the same answer either way, and no message is sent for a number that another user has verified. If two users type valid codes for one number at the same moment, the database lets one of them win, and the other has to use another number.

## Account page and API

The user finds **Phone number** on the account page (`/t/{tenant}/account/phone`). Changing the number removes the verification, the waiting code and the queued messages of the old number.

The management API has:

| Call | Does |
|---|---|
| `PUT /users/{user}/phone` with `{"phone_number": "..."}` | Sets the number, not verified. |
| `DELETE /users/{user}/phone` | Removes it. |
| `POST /users/{user}/phone/verification` | Sends a code to the user, who types it on the account page. |

`GET /users/{user}` and the list show `phone_number` and `phone_number_verified`. An administrator cannot mark a number as verified: only the code does that. The number is never written to the audit log (see [Audit log](../audit.md)).

## Sample receiver for Twilio

A receiver in Python with Flask that checks the signature and passes the message to [Twilio](https://www.twilio.com/docs/messaging). The account values come from the environment.

```python
import hashlib, hmac, os, time
from flask import Flask, request, abort
from twilio.rest import Client

app = Flask(__name__)
SECRET = os.environ["TUGRA_SMS_SECRET"].encode()
twilio = Client(os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"])
FROM = os.environ["TWILIO_FROM"]
seen = set()  # use a shared store with an expiry in production

def valid(header, body):
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    try:
        stamp = int(parts["t"])
    except (KeyError, ValueError):
        return False
    if abs(time.time() - stamp) > 300:
        return False
    expected = hmac.new(SECRET, f"{stamp}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))

@app.post("/tugra")
def tugra():
    body = request.get_data()
    if not valid(request.headers.get("Tugra-Signature", ""), body):
        abort(401)
    message = request.get_json()
    if message["request_id"] not in seen:
        twilio.messages.create(to=message["to"], from_=FROM, body=message["text"])
        seen.add(message["request_id"])
    return "", 204
```

## A generic receiver

Any language works. The receiver must read the raw body before it parses it, check the signature, and answer `2xx` only after it handed the message on. A shell test of the signature:

```sh
body='{"to":"+905551234567","text":"x","tenant":"acme","request_id":"r"}'
t=$(date +%s)
sig=$(printf '%s.%s' "$t" "$body" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.* //')
curl -X POST https://sms.example.com/tugra -H "Tugra-Signature: t=$t,v1=$sig" -d "$body"
```
