# Totp - TOTP two-factor authentication (RFC 6238)

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_TOTP`

## What this example teaches

TOTP is the code of six digits that an authenticator app (Google Authenticator, `Authy`) shows. This reads
a base32 shared secret, and calculates the current code. It verifies a submitted code within a window of
+/-1 step. Thus you can add a second factor to a protected route. `GET /totp` shows the current code (for this example only), and
`GET /totp/verify?code=NNNNNN` checks one.

**Decode the secret once, then compute / verify against the clock:**

```cpp
TotpV.secret.b32 = SECRET_B32;
TotpV.secret.out = g_secret;
TotpV.secret.cap = EMBED_SIZEOF(g_secret);
Totp.base32_decode(totp_work);
int n = TotpV.i32;
g_secret_len = (n > 0) ? (embed_word)n : 0;
```

```cpp
TotpV.k = g_secret;
TotpV.keylen = g_secret_len;
TotpV.digit = 6;
TotpV.step.unix_time = now_unix();
TotpV.step.t0 = 0;
TotpV.step.x = 30;
Totp.totp(totp_work);
embed_u32 code = TotpV.u32;

TotpV.check.otp = code;
TotpV.check.drift = 1;
Totp.verify(totp_work);
bool ok = TotpV.ok;
```

The last argument to `protocore_totp_verify` is the allowed step skew, which absorbs
clock drift between the device and the authenticator. For codes that match a real
app, sync the device clock to real time via NTP ([SNTP](../SNTP)). This
example uses a fixed clock base, and thus it needs nothing else.

**Security note.** The `/totp` endpoint that shows the live code exists only to make a test of this
example possible. Never show the current code in production.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_TOTP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/Totp/Totp.ino
```

```sh
code=$(curl -s http://<ip>/totp)
curl "http://<ip>/totp/verify?code=$code"   # {"ok":true}
```

## Annotated source

The complete sketch ([`Totp.ino`](Totp.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Totp.ino
 * @brief TOTP two-factor auth (RFC 6238) (PROTOCORE_ENABLE_TOTP).
 *
 * Decodes a base32 shared secret (the kind Google Authenticator / Authy import),
 * computes the current 6-digit code, and verifies a submitted one within a +/-1
 * step window. Use it as a second factor on a protected route.
 *   GET /totp              -> the current code (demo only; never expose in prod)
 *   GET /totp/verify?code=NNNNNN -> {"ok":true|false}
 *
 * For codes that match a real authenticator app, sync the clock to real time
 * (NTP); this example uses a fixed RTC base so it is self-contained.
 *
 * NOTE: enable it for the whole build. In platformio.ini:
 *     build_flags = -DPROTOCORE_ENABLE_TOTP=1
 * (Arduino IDE: it is already set for you in the build_opt.h beside this sketch. Thus it builds as-is.)
 */

#define PROTOCORE_ENABLE_TOTP 1

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "services/security/totp/totp.h"

static embed_u8 totp_work[16]; // the borrow an entry takes; Totp never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The shared secret, base32 (share this with the authenticator app at enrollment).
static const char *SECRET_B32 = "JBSWY3DPEHPK3PXP";
static embed_u8 g_secret[32];
static embed_word g_secret_len = 0;


static embed_u64 now_unix()
{
    // Self-contained demo clock; replace with real (NTP) time for app-matching codes.
    return 1700000000ull + millis() / 1000;
}

void setup()
{
    Serial.begin(115200);
    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    TotpV.secret.b32 = SECRET_B32;
    TotpV.secret.out = g_secret;
    TotpV.secret.cap = EMBED_SIZEOF(g_secret);
    Totp.base32_decode(totp_work);
    int n = TotpV.i32;
    g_secret_len = (n > 0) ? (embed_word)n : 0;

    on_http("/totp", HTTP_GET, [](embed_u8 id, HttpReq *) {
        TotpV.k = g_secret;
        TotpV.keylen = g_secret_len;
        TotpV.digit = 6;
        TotpV.step.unix_time = now_unix();
        TotpV.step.t0 = 0;
        TotpV.step.x = 30;
        Totp.totp(totp_work);
        embed_u32 code = TotpV.u32;
        char b[16];
        ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_DEC, 6u, 0u, EMBED_NULL}, MMGR_END}; const mmgr_fval values[] = {MMGR_VDEC((embed_u32)(code))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (embed_word)(EMBED_SIZEOF(b)), .spec = spec, .vals = values, .nvals = 1u); }()); // zero-pad to 6 digits
        send_text(id, 200, "text/plain", b);
    });
    on_http("/totp/verify", HTTP_GET, [](embed_u8 id, HttpReq *req) {
        const char *code_s = HttpParser.get_query(protocore_http_parser_span(), req, "code");
        embed_u32 code = code_s ? (embed_u32)EMBED_CALL(cellul.to_ulong_in, TransfiguroCfg, .src = code_s, .base = 10u) : 0;
        TotpV.k = g_secret;
        TotpV.keylen = g_secret_len;
        TotpV.digit = 6;
        TotpV.step.unix_time = now_unix();
        TotpV.step.t0 = 0;
        TotpV.step.x = 30;
        TotpV.check.otp = code;
        TotpV.check.drift = 1;
        Totp.verify(totp_work);
        bool ok = TotpV.ok;
        send_text(id, 200, "application/json", ok ? "{\"ok\":true}" : "{\"ok\":false}");
    });
    begin_http(80, EMBED_NULL);
}

void loop()
{
    handle();
}
```
