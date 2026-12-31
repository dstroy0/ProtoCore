// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file http_clock.c
 * @brief Which clock the HTTP Date header reads - implementation. See http_clock.h.
 */

#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_HTTP_CLOCK

#include "server/core/worker/worker.h" // the end this module's bytes come from
#include "server/io/http_clock/http_clock.h"
#include "shared/http_date/http_date.h" // HttpDate.format: the rendering this chooses an instant for

#if PROTOCORE_ENABLE_TIME_SOURCE
#include "server/clock/time_source/time_source.h" // protocore_time_now: the registry's best source
#elif PROTOCORE_ENABLE_NTP
#include "network_drivers/application/ntp_service/ntp_service.h" // NtpService.epoch: the only clock here
#endif

EMBED_BEGIN_DECLS

// PROTOCORE_HTTP_CLOCK_BORROW - the bytes this module runs out of - is stated in protocore_config.h,
// which sums it into the plaintext arena. One region: the rendered date, held from the render until
// the caller copied it out.
#define HTTP_CLOCK_OFF_IMF 0u
EMBED_STATIC_ASSERT(HTTP_CLOCK_OFF_IMF + PROTOCORE_HTTP_DATE_MAX <= PROTOCORE_HTTP_CLOCK_BORROW,
                    "PROTOCORE_HTTP_CLOCK_BORROW is smaller than the IMF-fixdate it has to hold - raise it to at least "
                    "PROTOCORE_HTTP_DATE_MAX");

// char. Thus alignment is 1 by the standard and the offset needs no alignment assert.
#define HTTP_CLOCK_IMF(w)                                                                                              \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const char *)(const void *)((w) + HTTP_CLOCK_OFF_IMF),                                      \
        default: (char *)(void *)((w) + HTTP_CLOCK_OFF_IMF))

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_HTTP_CLOCK_BORROW persistent bytes
} HttpClockOwnCtx;
static HttpClockOwnCtx s_own;

// The cellblock of the span, apart from the plaintext arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(http_clock_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_HTTP_CLOCK_BORROW));
LocusCarcerum(http_clock_span_site, MMGR_MINIMUM_SECURITY(http_clock_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_http_clock_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_plain_persist_from(&http_clock_span_site.http_clock_span_cells,
                                                                PROTOCORE_HTTP_CLOCK_BORROW);
    }
    return s_own.borrow;
}

void protocore_http_clock_date(embed_u8 *work)
{
    // Zero is what both arms below produce before a sync. It is what HttpDate.format renders as
    // an empty string - so a clock-less boot emits no Date and not a wrong one.
    embed_i64 epoch = 0;

#if PROTOCORE_ENABLE_TIME_SOURCE
    // The registry answers from whichever of NTP / GPS / RTC / ... is registered and has valid
    // time, by priority. It subsumes the NTP-only arm. Thus it is asked first.
    epoch = (embed_i64)protocore_time_now();
#elif PROTOCORE_ENABLE_NTP
    // NtpService.epoch DEREFERENCES the borrow it is handed - it reads the sync instant out of
    // NTP_SERVICE_CTX - so it gets that module's own span, not this one's.
    NtpService.epoch(protocore_ntp_service_span());
    epoch = NtpServiceV.value;
#endif

    HttpDateV.args.epoch = epoch;
    HttpDateV.args.out = HTTP_CLOCK_IMF(work);
    HttpDateV.args.out_cap = PROTOCORE_HTTP_DATE_MAX;
    HttpDate.format(work);

    HttpClockV.n = HttpDateV.n;
    HttpClockV.imf = HTTP_CLOCK_IMF(work);
}

/** @brief The operands and the outcome. */
HttpClockVars HttpClockV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_HTTP_CLOCK
