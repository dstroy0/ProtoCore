// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_UMATI_H
#define PROTOCORE_UMATI_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file umati.h
 * @brief umati - OPC UA for Machine Tools (OPC 40501-1) information model (PROTOCORE_ENABLE_UMATI).
 *
 * umati ("universal machine technology interface") is the OPC UA companion specification for machine
 * tools (VDW / OPC Foundation, OPC 40501-1, namespace `http://opcfoundation.org/UA/MachineTool/`). It
 * standardizes how a machine tool exposes its identity and live state so any umati / OPC UA client (the
 * umati dashboard, UaExpert, python `asyncua`, ...) reads the same structure across vendors.
 *
 * This module builds the MachineTool address space on top of the OPC UA Binary server
 * (`services/opcua`, PROTOCORE_ENABLE_OPCUA): it registers a Browse + Read resolver that answers for the
 * MachineTool node hierarchy and serves live values out of a caller-owned @ref UmatiMachineTool struct
 * you refresh in your loop. No heap, no stdlib - the model is a fixed node table, the values are
 * pointers/scalars in your struct.
 *
 * Model exposed (BrowseNames per OPC 40501-1), under the Objects folder:
 *
 * MachineTool
 * Identification   Manufacturer, Model, SerialNumber, YearOfConstruction, SoftwareRevision,
 * ProductInstanceUri
 * Monitoring
 * MachineTool    OperationMode, PowerOnDuration
 * Channel        ChannelState, FeedOverride, RapidOverride, ActiveProgram
 * Spindle        RotationSpeed, OverrideValue, IsRotating
 * Axis_X/Y/Z     ActualPosition
 * Production       ActiveProgram, ProducedPartCount
 * Notification     ActiveMessage, Severity
 *
 * The model is read-only: the machine reports, and the client observes. It has one Channel/Spindle and
 * three linear axes (the common embedded machine). The values have the BrowseNames of OPC 40501-1. The
 * model does not have the TypeDefinitions of the companion specification. The server does not serve the
 * MachineTool URI in its NamespaceArray node, because that needs an array Variant in the base server. A
 * usual OPC UA client still reads the structure, and reads each value by its BrowseName.
 *
 * @c work is PROTOCORE_UMATI_BORROW bytes the CALLER took, at an address it knows. It is not held past the call. Thus
 * nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date     2026
 */

/** @brief The OPC UA for Machine Tools companion-spec namespace URI (OPC 40501-1). */
#define UMATI_NS_URI "http://opcfoundation.org/UA/MachineTool/"

/**
 * @brief MachineTool OperationMode (OPC 40501-1 MachineOperationMode). Exposed as Int32; the numeric
 *        values follow the companion-spec enumeration. The machine reports its current mode.
 */
EMBED_ENUM_BYTE(UmatiOperationMode,
                UMATI_OP_OTHER = 0,     ///< a mode outside the ones below.
                UMATI_OP_MANUAL = 1,    ///< hand / jog operation.
                UMATI_OP_MDA = 2,       ///< manual data automatic (single-block MDI).
                UMATI_OP_AUTOMATIC = 3, ///< running a stored program automatically.
                UMATI_OP_SETUP = 4,     ///< set-up / preparation.
);

/**
 * @brief Channel state (OPC 40501-1 ChannelState). Exposed as Int32; the numeric values follow the
 *        companion-spec enumeration.
 */
EMBED_ENUM_BYTE(UmatiChannelState,
                UMATI_CH_INTERRUPTED = 0, ///< program interrupted / feed hold.
                UMATI_CH_RESET = 1,       ///< channel reset (no program active).
                UMATI_CH_RUNNING = 2,     ///< a program is executing.
                UMATI_CH_WAITING = 3,     ///< waiting (e.g. for a synchronization / dwell).
);

/** @brief MachineTool identification (OPC 40501-1 Identification, subtype of Machinery MachineIdentification). */
typedef struct
{
    const char *manufacturer;         ///< Manufacturer (LocalizedText -> String).
    const char *model;                ///< Model (LocalizedText -> String).
    const char *serial_number;        ///< SerialNumber (String).
    const char *software_revision;    ///< SoftwareRevision (String).
    const char *product_instance_uri; ///< ProductInstanceUri (String) - the unique instance URI.
    embed_u16 year_of_construction;   ///< YearOfConstruction (UInt16, exposed as UInt32).
} UmatiIdentification;

/** @brief One Channel's live monitoring values (OPC 40501-1 ChannelType, common subset). */
typedef struct
{
    UmatiChannelState state;    ///< ChannelState.
    double feed_override;       ///< FeedOverride (%).
    double rapid_override;      ///< RapidOverride (%).
    const char *active_program; ///< ActiveProgram.Name (the running NC program).
} UmatiChannel;

/** @brief One Spindle's live monitoring values (OPC 40501-1 SpindleType, common subset). */
typedef struct
{
    double rotation_speed;  ///< RotationSpeed (rpm).
    double override_value;  ///< OverrideValue (%).
    embed_bool is_rotating; ///< IsRotating.
} UmatiSpindle;

/** @brief One linear Axis' live monitoring value (OPC 40501-1 LinearAxisType, common subset). */
typedef struct
{
    double actual_position; ///< ActualPosition (mm).
} UmatiAxis;

/**
 * @brief The whole MachineTool the server exposes. Own it in your sketch and refresh its fields each
 *        loop from your machine I/O. The umati resolvers read straight out of it (no copy). String
 *        fields may be null (served as an empty String).
 */
typedef struct
{
    const char *name;                  ///< MachineTool BrowseName / DisplayName (the machine's name).
    UmatiIdentification ident;         ///< Identification.
    UmatiOperationMode operation_mode; ///< Monitoring.MachineTool.OperationMode.
    double power_on_duration_s;        ///< Monitoring.MachineTool.PowerOnDuration (seconds).
    UmatiChannel channel;              ///< Monitoring.Channel.
    UmatiSpindle spindle;              ///< Monitoring.Spindle.
    UmatiAxis axis_x;                  ///< Monitoring.Axis_X.
    UmatiAxis axis_y;                  ///< Monitoring.Axis_Y.
    UmatiAxis axis_z;                  ///< Monitoring.Axis_Z.
    const char *active_program;        ///< Production.ActiveProgram.Name.
    embed_u32 produced_part_count;     ///< Production.ProducedPartCount.
    const char *message_text;          ///< Notification.ActiveMessage (most-recent active message text).
    embed_u32 message_severity;        ///< Notification.Severity (0..1000, OPC UA event severity scale).
} UmatiMachineTool;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*bind)(embed_u8 *, const UmatiMachineTool *);
    void (*install)(embed_u8 *, const UmatiMachineTool *);
} UmatiNs;
PROTOCORE_NS_LAYOUT(UmatiNs, bind, install);

/**
 * @brief Bind the MachineTool the resolvers serve. mt must outlive the .
 * @param work PROTOCORE_UMATI_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mt Mt
 */
void protocore_umati_bind(embed_u8 *work, const UmatiMachineTool *mt);
/**
 * @brief Convenience: bind mt and register both resolvers on the OPC UA .
 * @param work PROTOCORE_UMATI_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mt Mt
 */
void protocore_umati_install(embed_u8 *work, const UmatiMachineTool *mt);

/**
 * @brief The PROTOCORE_UMATI_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_umati_span(void);

/** @brief Module namespace. */
PROTOCORE_NS UmatiNs Umati PROTOCORE_UNUSED = {.bind = protocore_umati_bind, .install = protocore_umati_install};

EMBED_END_DECLS

#endif // PROTOCORE_UMATI_H
