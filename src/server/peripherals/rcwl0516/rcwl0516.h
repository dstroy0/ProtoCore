// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_RCWL0516_H
#define PROTOCORE_RCWL0516_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file rcwl0516.h
 * @brief RCWL-0516 microwave Doppler presence sensor, and the shared one-GPIO presence facade
(PROTOCORE_ENABLE_RCWL0516).
 *
 * The RCWL-0516 (RCWL-9196 controller + MMBR941M RF amp, ~3.18 GHz Doppler) has no data protocol at
 * all: a single 3.3 V **OUT** pin that latches HIGH when a moving reflector is detected and returns
 * LOW once its own retrigger window expires. Everything interesting is therefore in *time*, not in
 * bytes - which is what this module provides.
 *
 * Two problems a bare `digitalRead()` does not solve, and this does:
 *
 * 1. **Chatter.** The OUT pin is driven by an analog comparator. Thus around the detection threshold
 * it can flicker. A raw read turns one person walking past into a burst of presence events.
 * A level must therefore hold for @ref PresenceCore::debounce_ms before it is believed.
 *
 * 2. **Gaps.** The module drops OUT between retriggers. Thus a person who is present but briefly
 * still reads as absent for a moment. Presence is therefore held for
 * @ref PresenceCore::hold_ms past the last believed-HIGH sample, which turns a stream of
 * retriggers into one continuous "occupied" span instead of a flapping boolean.
 *
 * The core is pure and takes an explicit @p now, exactly like `services/hotswap`: it decides, the
 * binding acts. That makes the whole machine host-testable by injecting pin levels against a
 * synthetic clock, with no GPIO and no real time involved. All timing comparisons are unsigned
 * differences. Thus they are wrap-safe across a `millis()` rollover.
 *
 * @ref PresenceCore is deliberately sensor-agnostic: it is a debounced, hold-extended view of one
 * active-high presence pin. The RCWL-0516 is simply its first user, via the
 * @ref protocore_rcwl0516_core_init defaults - the HMMD's OUT pin, a PIR, or an HB100 can reuse the same
 * core by supplying their own two constants.
 *
 * Fail-safe start: a freshly initialized core reports *absent* and treats the pin as idle. Thus
 * presence is only ever reported after it has actually been observed and believed. Claiming
 * presence you have not yet measured is the failure mode worth avoiding.
 *
 * @c work is PROTOCORE_RCWL0516_BORROW bytes the CALLER took, at an address it knows. It is not held past the call.
Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/**
 * @brief Default hold time (ms) for the RCWL-0516.
 *
 * The module's own retrigger window is ~2 s. Thus holding for at least that long bridges the gap
 * between retriggers while a target is still present.
 */
#ifndef PROTOCORE_RCWL0516_HOLD_MS
#define PROTOCORE_RCWL0516_HOLD_MS 2000
#endif

/** @brief Default debounce (ms) for the RCWL-0516 - long enough to swallow comparator chatter. */
#ifndef PROTOCORE_RCWL0516_DEBOUNCE_MS
#define PROTOCORE_RCWL0516_DEBOUNCE_MS 50
#endif

/** @brief Debounced, hold-extended state of one active-high presence pin. Pure: it decides. */
typedef struct
{
    embed_u32 debounce_ms;  ///< a level must hold this long before it is believed.
    embed_u32 hold_ms;      ///< presence persists this long past the last believed-HIGH sample.
    embed_u32 raw_since_ms; ///< when the raw pin level last changed.
    embed_u32 last_high_ms; ///< when the believed level was last HIGH.
    embed_u8 raw;           ///< last raw pin level as sampled (0/1).
    embed_u8 stable;        ///< believed level, after debouncing (0/1).
    embed_u8 present;       ///< presence output (0/1) - @ref stable, extended by @ref hold_ms.
    embed_u8 changed;       ///< set when @ref present flipped; cleared by @ref protocore_rcwl0516_presence_take_event.
} PresenceCore;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*presence_init)(const embed_u8 *, PresenceCore *, embed_u32, embed_u32, embed_u32);
    embed_bool (*presence_update)(const embed_u8 *, PresenceCore *, embed_bool, embed_u32);
    embed_bool (*presence_get)(const embed_u8 *, const PresenceCore *);
    embed_bool (*presence_take_event)(const embed_u8 *, PresenceCore *);
    void (*core_init)(const embed_u8 *, PresenceCore *, embed_u32);
    embed_bool (*begin)(embed_u8 *, int);
    embed_bool (*poll)(embed_u8 *);
    embed_bool (*present)(embed_u8 *);
} Rcwl0516Ns;
PROTOCORE_NS_LAYOUT(Rcwl0516Ns, presence_init, presence_update, presence_get, presence_take_event, core_init, begin,
                    poll, present);

/**
 * @brief Initialize to *absent* at now, with the pin treated as idle (LOW). .
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param c C
 * @param debounce_ms 0 disables debouncing (every sample is believed immediately)
 * @param hold_ms 0 disables the hold (presence follows the debounced level exactly)
 * @param now Now
 */
void protocore_rcwl0516_presence_init(const embed_u8 *work, PresenceCore *c, embed_u32 debounce_ms, embed_u32 hold_ms,
                                      embed_u32 now);
/**
 * @brief Feed one sample of the presence pin. Call it as often as .
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param c C
 * @param pin_high Pin high
 * @param now Now
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rcwl0516_presence_update(const embed_u8 *work, PresenceCore *c, embed_bool pin_high,
                                              embed_u32 now);
/**
 * @brief Current presence, without sampling.
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param c C
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rcwl0516_presence_get(const embed_u8 *work, const PresenceCore *c);
/**
 * @brief Consume the presence-changed event.
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param c C
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_rcwl0516_presence_take_event(const embed_u8 *work, PresenceCore *c);
/**
 * @brief Initialize c with the RCWL-0516 defaults .
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param c C
 * @param now Now
 */
void protocore_rcwl0516_core_init(const embed_u8 *work, PresenceCore *c, embed_u32 now);
/**
 * @brief Make @p out_pin an input, and start the presence core.
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param out_pin the pin of the OUT line of the module
 * @return EMBED_TRUE on success. A negative pin gives false and changes nothing.
 */
embed_bool protocore_rcwl0516_begin(embed_u8 *work, int out_pin);
/**
 * @brief Read the pin and the clock, and update the presence.
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return EMBED_TRUE when this sample starts or ends a presence. Before begin() it is false.
 */
embed_bool protocore_rcwl0516_poll(embed_u8 *work);
/**
 * @brief Latest debounced, hold-extended presence.
 * @param work PROTOCORE_RCWL0516_BORROW bytes the caller took. The call does not keep it after it returns.
 */
embed_bool protocore_rcwl0516_present(embed_u8 *work);

/**
 * @brief The PROTOCORE_RCWL0516_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_rcwl0516_span(void);

/** @brief Module namespace. */
PROTOCORE_NS Rcwl0516Ns Rcwl0516 PROTOCORE_UNUSED = {.presence_init = protocore_rcwl0516_presence_init,
                                                     .presence_update = protocore_rcwl0516_presence_update,
                                                     .presence_get = protocore_rcwl0516_presence_get,
                                                     .presence_take_event = protocore_rcwl0516_presence_take_event,
                                                     .core_init = protocore_rcwl0516_core_init,
                                                     .begin = protocore_rcwl0516_begin,
                                                     .poll = protocore_rcwl0516_poll,
                                                     .present = protocore_rcwl0516_present};

EMBED_END_DECLS

#endif // PROTOCORE_RCWL0516_H
