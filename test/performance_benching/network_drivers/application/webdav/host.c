// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host-side microbenchmark for the WebDAV 207 Multi-Status builder (RFC 4918). It is the pure,
// transport/filesystem-free hot op that runs on every PROPFIND response. That is one protocore_webdav_ms_entry for each
// directory child, plus the XML escape on each href/property. The device number comes from the rig /bench endpoint.
// This host ns/op + MB/s is a relative baseline (a fast RPi core), and not the device cost. The 207 builder is pure.
//
// Thus it links standalone. Build + run:
//
// ```
//   gcc -O2 -std=c11 -I. -Isrc -Itest/mocks -Itest/support -Itest/performance_benching/common
//   -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_WEBDAV=1
//   test/performance_benching/network_drivers/application/webdav/host.c
//   src/network_drivers/application/webdav/webdav.c -o /tmp/bw && /tmp/bw
// ```

#define PROTOCORE_ENABLE_FILE_SERVING 1
#define PROTOCORE_ENABLE_WEBDAV 1
#include "network_drivers/application/webdav/webdav.h"

#include "host_bench.h"

static embed_u8 webdav_work[16]; // the borrow an entry takes; Webdav never reads it

int main(void)
{
    hbench_header();

    static char buf[8192];
    const char *mtime = "Mon, 07 Jul 2026 12:00:00 GMT";

    // One <response> entry for a file (the per-child PROPFIND hot op).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            1000000,
            {
                embed_word webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), 0, "/dav/report.txt",
                                                      EMBED_FALSE, 4096, mtime, "text/plain");
                embed_word n = webdav_n;
                sink += n;
            },
            ns);
        embed_word webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), 0, "/dav/report.txt", EMBED_FALSE,
                                              4096, mtime, "text/plain");
        embed_word bytes = webdav_n;
        hbench_row("webdav", "ms_entry file", ns, (double)bytes);
        (void)sink;
    }

    // A whole Depth-1 directory listing: prolog + 8 children + epilog (a realistic PROPFIND body).
    {
        volatile embed_word sink = 0;
        double ns = 0.0;
        HBENCH_NS(
            200000,
            {
                embed_word webdav_n = Webdav.ms_begin(webdav_work, buf, EMBED_SIZEOF(buf), 0);
                embed_word len = webdav_n;
                webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dav/", EMBED_TRUE, 0, mtime, "");
                len = webdav_n;
                for (int k = 0; k < 8; k++)
                {
                    embed_word webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len,
                                                          "/dav/sensor-log.csv", EMBED_FALSE, 12800, mtime, "text/csv");
                    len = webdav_n;
                }
                webdav_n = Webdav.ms_end(webdav_work, buf, EMBED_SIZEOF(buf), len);
                len = webdav_n;
                sink += len;
            },
            ns);
        embed_word webdav_n = Webdav.ms_begin(webdav_work, buf, EMBED_SIZEOF(buf), 0);
        embed_word len = webdav_n;
        webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dav/", EMBED_TRUE, 0, mtime, "");
        len = webdav_n;
        for (int k = 0; k < 8; k++)
        {
            embed_word webdav_n = Webdav.ms_entry(webdav_work, buf, EMBED_SIZEOF(buf), len, "/dav/sensor-log.csv",
                                                  EMBED_FALSE, 12800, mtime, "text/csv");
            len = webdav_n;
        }
        webdav_n = Webdav.ms_end(webdav_work, buf, EMBED_SIZEOF(buf), len);
        len = webdav_n;
        hbench_row("webdav", "PROPFIND depth-1 (8)", ns, (double)len);
        (void)sink;
    }

    // XML-escape an href with the five escapable characters (per href / property tag).
    {
        char esc[256];
        volatile embed_word sink = 0;
        double ns = 0.0;
        embed_word webdav_n = Webdav.xml_escape(webdav_work, esc, EMBED_SIZEOF(esc), "/dav/a&b<c>\"d'e.txt");
        HBENCH_NS(2000000, sink += webdav_n, ns);
        webdav_n = Webdav.xml_escape(webdav_work, esc, EMBED_SIZEOF(esc), "/dav/a&b<c>\"d'e.txt");
        embed_word bytes = webdav_n;
        hbench_row("webdav", "xml_escape", ns, (double)bytes);
        (void)sink;
    }

    return 0;
}
