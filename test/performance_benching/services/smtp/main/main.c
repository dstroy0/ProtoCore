// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the SMTP client (services/net/smtp): the full smtp_run() dialogue
// end to end (greeting / EHLO / MAIL FROM / RCPT TO / DATA / message-build+dot-stuff / QUIT), driven
// over a scripted in-memory transport (canned server replies, sink send). Pure - no network, no TLS;
// this exercises the reply parser plus the message builder together.
//
// Build/flash:  idf.py -C test/performance_benching/smtp -t upload --upload-port COM7
#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/net/smtp/smtp.h"

// Scripted transport: recv() hands back canned server replies in sequence; send() is a sink.
typedef struct Script
{
    const char *const *replies;
    embed_word count;
    embed_word idx;
} Script;
static int scr_send(void *, const embed_u8 *, embed_word len)
{
    return (int)len;
}
static int scr_recv(void *ctx, embed_u8 *buf, embed_word cap)
{
    Script *s = (Script *)ctx;
    if (s->idx >= s->count)
    {
        return -1;
    }
    const char *r = s->replies[s->idx++];
    embed_word n = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (r), .cap = MMGR_CARCER_MAX);
    if (n > cap)
    {
        n = cap;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (buf), .src = (r), .bytes = (n));
    return (int)n;
}

void dbench_run(void)
{
    const char *const HAPPY[] = {
        "220 mail.example.com ESMTP ready\r\n",
        "250-mail.example.com Hello [10.0.0.9]\r\n250 AUTH LOGIN\r\n",
        "250 2.1.0 Sender OK\r\n",
        "250 2.1.5 Recipient OK\r\n",
        "354 End data with <CR><LF>.<CR><LF>\r\n",
        "250 2.0.0 Ok: queued as ABC123\r\n",
        "221 2.0.0 Bye\r\n",
    };
    SmtpV.session.host = "mail.example.com";
    SmtpV.session.port = 25;
    SmtpV.session.security = SMTP_PLAIN;
    SmtpV.session.client_name = "esp32";
    SmtpV.auth.user = EMBED_NULL;
    SmtpV.auth.pass = EMBED_NULL;
    SmtpV.envelope.reverse_path = "rig@pc";
    SmtpV.envelope.forward_path = "ops@pc";
    SmtpV.content.subject = "pc rig alert";
    SmtpV.content.body = "temperature 84C over threshold\nheap low\n";
    SmtpV.transport.send = scr_send;
    SmtpV.transport.recv = scr_recv;
    SmtpV.transport.starttls = EMBED_NULL;

    for (;;)
    {
        DBENCH_BANNER("smtp");
        volatile int sink = 0;
        Script sc;
        sc.replies = HAPPY;
        sc.count = 7;
        SmtpV.transport.ctx = &sc;
        DBENCH_OP("smtp_run full dialogue", 50000, {
            sc.idx = 0; // rewind the scripted server for each run
            Smtp.run(protocore_smtp_span());
            sink += (int)SmtpV.result;
        });
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("smtp")
