// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ota_rollback.h
 * @brief OTA rollback protection / soft-brick safeguard (PROTOCORE_ENABLE_OTA_ROLLBACK).
 *
 * After an OTA update the new image boots in the PENDING_VERIFY state. This service
 * decides, each tick, whether to commit it (a self-test passed), roll back to the
 * previous image (self-test failed, or the confirm window elapsed without success),
 * or keep waiting - so a bad update self-heals instead of soft-bricking. The
 * decision is a pure function (host-tested); the commit / rollback reach the platform
 * seam. Needs the bootloader's app-rollback support.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_OTA_ROLLBACK_H
#define PROTOCORE_OTA_ROLLBACK_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_OTA_ROLLBACK

EMBED_BEGIN_DECLS

/** @brief OTA image states, mirroring PROTOCORE_PLATFORM_IMG_* so the core is host-pure. These arrive
 *  from the platform seam as a embed_u8 and are compared. Thus integer constants - cast-free. */
#define PROTOCORE_OTA_IMG_NEW 0
#define PROTOCORE_OTA_IMG_PENDING_VERIFY 1
#define PROTOCORE_OTA_IMG_VALID 2
#define PROTOCORE_OTA_IMG_INVALID 3
#define PROTOCORE_OTA_IMG_ABORTED 4
#define PROTOCORE_OTA_IMG_UNDEFINED 0xFF

/** @brief What the rollback tick should do. */
EMBED_ENUM_BYTE(protocore_ota_action,
                PROTOCORE_OTA_WAIT = 0,     ///< still pending, within the window: keep waiting.
                PROTOCORE_OTA_COMMIT = 1,   ///< self-test passed: mark the image valid.
                PROTOCORE_OTA_ROLLBACK = 2, ///< self-test failed or window elapsed: roll back + reboot.
);

// ---------------------------------------------------------------------------
// Host-testable decision core
// ---------------------------------------------------------------------------

/** @brief What the pure decision reads. */
typedef struct
{
    embed_u8 img_state;      ///< the running image's state (PROTOCORE_OTA_IMG_*)
    embed_bool self_test_ok; ///< the application has confirmed itself healthy
    embed_u32 ms_since_boot; ///< how long this image has been running
    embed_u32 window_ms;     ///< how long it has to confirm before the rollback self-heals
} OtaDecideArgs;

/**
 * @brief The OTA confirm-or-roll-back policy.
 *
 * A caller sets the members a call takes, invokes it through ::OtaRollback, and reads the outcome
 * off the same handle. The decision is pure; the commit and the rollback reach the platform seam.
 *
 * @var OtaRollbackVars::decide_args
 *                                    what the pure decision reads
 * @var OtaRollbackVars::self_test_ok
 *                                    what a tick reports about the application's own health
 * @var OtaRollbackVars::action
 *                                    the action a decide or a tick chose
 * @var OtaRollbackVars::img_state
 *                                    the running image's state a lookup reports
 * @var OtaRollbackNs::decide
 *                                  choose an action, reading nothing outside decide_args
 * @var OtaRollbackNs::state
 *                                  the running image's state, from the platform seam
 * @var OtaRollbackNs::commit
 *                                  mark the running image valid and cancel the pending rollback
 * @var OtaRollbackNs::rollback
 *                                  mark it invalid and reboot into the previous one
 * @var OtaRollbackNs::tick
 *                                  decide against the clock, then carry the decision out
 *
 * No storage member: the policy holds nothing between calls; the image state lives in the part.
 */
typedef struct
{
    OtaDecideArgs decide_args;
    embed_bool self_test_ok;
    protocore_ota_action action;
    embed_u8 img_state;
} OtaRollbackVars;

/** @brief The operands and the outcome. */
extern OtaRollbackVars OtaRollbackV;

/** @brief The entries. */
typedef struct
{
    void (*const decide)(const embed_u8 *work);
    void (*const state)(const embed_u8 *work);
    void (*const commit)(const embed_u8 *work);
    void (*const rollback)(const embed_u8 *work);
    void (*const tick)(const embed_u8 *work);
} OtaRollbackNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in OtaRollbackV, or a region of the borrow at a fixed offset.
void protocore_ota_rollback_decide(const embed_u8 *work);
void protocore_ota_rollback_state(const embed_u8 *work);
void protocore_ota_rollback_commit(const embed_u8 *work);
void protocore_ota_rollback_rollback(const embed_u8 *work);
void protocore_ota_rollback_tick(const embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `OtaRollback.decide(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const OtaRollbackNs OtaRollback __attribute__((unused)) = {
    .decide = protocore_ota_rollback_decide,
    .state = protocore_ota_rollback_state,
    .commit = protocore_ota_rollback_commit,
    .rollback = protocore_ota_rollback_rollback,
    .tick = protocore_ota_rollback_tick,
};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_OTA_ROLLBACK

#endif // PROTOCORE_OTA_ROLLBACK_H
