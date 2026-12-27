// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_ROBOTICS_H
#define PROTOCORE_ROBOTICS_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file robotics.h
 * @brief OPC UA for Robotics (OPC 40010-1) MotionDevice information model (PROTOCORE_ENABLE_ROBOTICS).
 *
 * OPC 40010-1 "OPC UA for Robotics - Part 1: Vertical Integration" (VDMA / OPC Foundation, namespace
 * `http://opcfoundation.org/UA/Robotics/`) standardizes how an industrial robot / motion device exposes
 * its identity and live motion state so any OPC UA client (UaExpert, python `asyncua`, open62541, ...)
 * reads the same MotionDeviceSystem structure across vendors.
 *
 * This module builds the MotionDeviceSystem address space on top of the OPC UA Binary server
 * (`services/opcua`, PROTOCORE_ENABLE_OPCUA): it registers a Browse + Read resolver that answers for the
 * MotionDeviceSystem node hierarchy and serves live values out of a caller-owned @ref
 * RoboticsMotionDeviceSystem struct you refresh in your loop. Same pattern as `services/umati`
 * (OPC 40501-1); no heap, no stdlib - the model is a fixed node table, the values are pointers/scalars
 * in your struct.
 *
 * Model exposed (BrowseNames per OPC 40010-1), under the Objects folder:
 *
 * MotionDeviceSystem
 * MotionDevices (Folder)
 * MotionDevice     Manufacturer, Model, ProductCode, SerialNumber, MotionDeviceCategory
 * ParameterSet   OnPath, InControl, SpeedOverride
 * Axes (Folder)
 * Axis_1..N    ActualPosition, ActualSpeed, ActualAcceleration, MotionProfile
 * Controllers (Folder)
 * Controller       Manufacturer, Model, ProductCode, SerialNumber
 * Software       Manufacturer, Model, SoftwareRevision
 * SafetyStates (Folder)
 * SafetyState
 * ParameterSet   OperationalMode, EmergencyStop, ProtectiveStop
 *
 * The model is read-only: the robot reports, and the client observes. It has one MotionDevice / Controller /
 * SafetyState, and PROTOCORE_ROBOTICS_AXES axes (the common embedded robot). The values have the BrowseNames
 * of OPC 40010-1. The model does not have the TypeDefinitions or the PowerTrains of the companion
 * specification. The server does not serve the Robotics URI in its NamespaceArray node, because that needs
 * an array Variant in the base server. A usual OPC UA client still reads the structure, and reads each value
 * by its BrowseName.
 *
 * @c work is PROTOCORE_ROBOTICS_BORROW bytes the CALLER took, at an address it knows. It is not held past the call.
 * Thus nothing here aliases it. This module alone sets the layout of those bytes, and this file never names it.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date     2026
 */

/** @brief The OPC UA for Robotics companion-spec namespace URI (OPC 40010-1). */
#define ROBOTICS_NS_URI "http://opcfoundation.org/UA/Robotics/"

/**
 * @brief MotionDeviceCategory (OPC 40010-1 MotionDeviceCategoryEnumeration). Exposed as Int32; the
 *        numeric values follow the companion-spec enumeration.
 */
EMBED_ENUM_BYTE(RoboticsMotionDeviceCategory,
                ROBOTICS_CAT_OTHER = 0,             ///< a category outside the ones below.
                ROBOTICS_CAT_ARTICULATED_ROBOT = 1, ///< articulated (jointed-arm) robot.
                ROBOTICS_CAT_SCARA_ROBOT = 2,       ///< SCARA robot.
                ROBOTICS_CAT_CARTESIAN_ROBOT = 3,   ///< cartesian / gantry robot.
                ROBOTICS_CAT_SPHERICAL_ROBOT = 4,   ///< spherical / polar robot.
                ROBOTICS_CAT_PARALLEL_ROBOT = 5,    ///< parallel (delta) robot.
                ROBOTICS_CAT_CYLINDRICAL_ROBOT = 6, ///< cylindrical robot.
);

/**
 * @brief Axis MotionProfile (OPC 40010-1 AxisMotionProfileEnumeration). Exposed as Int32; the numeric
 *        values follow the companion-spec enumeration.
 */
EMBED_ENUM_BYTE(RoboticsMotionProfile,
                ROBOTICS_PROFILE_OTHER = 0,          ///< a profile outside the ones below.
                ROBOTICS_PROFILE_ROTARY = 1,         ///< rotary axis (bounded travel).
                ROBOTICS_PROFILE_ROTARY_ENDLESS = 2, ///< rotary axis with endless rotation.
                ROBOTICS_PROFILE_LINEAR = 3,         ///< linear axis (bounded travel).
                ROBOTICS_PROFILE_LINEAR_ENDLESS = 4, ///< linear axis with endless travel.
);

/**
 * @brief SafetyState OperationalMode (OPC 40010-1 OperationalModeEnumeration). Exposed as Int32; the
 *        numeric values follow the companion-spec enumeration.
 */
EMBED_ENUM_BYTE(RoboticsOperationalMode,
                ROBOTICS_MODE_OTHER = 0,                ///< a mode outside the ones below.
                ROBOTICS_MODE_MANUAL_REDUCED_SPEED = 1, ///< manual jog, reduced speed (T1).
                ROBOTICS_MODE_MANUAL_HIGH_SPEED = 2,    ///< manual, high speed (T2).
                ROBOTICS_MODE_AUTOMATIC = 3,            ///< automatic program execution.
                ROBOTICS_MODE_AUTOMATIC_EXTERNAL = 4,   ///< automatic, externally commanded.
);

/** @brief One axis' live monitoring values (OPC 40010-1 AxisType, common subset). */
typedef struct
{
    double actual_position;               ///< ActualPosition (mm or deg).
    double actual_speed;                  ///< ActualSpeed.
    double actual_acceleration;           ///< ActualAcceleration.
    RoboticsMotionProfile motion_profile; ///< MotionProfile.
} RoboticsAxis;

/** @brief The Controller identity + software (OPC 40010-1 ControllerType + SoftwareType). */
typedef struct
{
    const char *manufacturer;    ///< Manufacturer (LocalizedText -> String).
    const char *model;           ///< Model (LocalizedText -> String).
    const char *product_code;    ///< ProductCode (String).
    const char *serial_number;   ///< SerialNumber (String).
    const char *sw_manufacturer; ///< Software.Manufacturer (String).
    const char *sw_model;        ///< Software.Model (String).
    const char *sw_revision;     ///< Software.SoftwareRevision (String).
} RoboticsController;

/** @brief The SafetyState (OPC 40010-1 SafetyStateType, common subset). */
typedef struct
{
    RoboticsOperationalMode operational_mode; ///< ParameterSet.OperationalMode.
    embed_bool emergency_stop;                ///< ParameterSet.EmergencyStop.
    embed_bool protective_stop;               ///< ParameterSet.ProtectiveStop.
} RoboticsSafetyState;

/** @brief One MotionDevice: identity + live motion state (OPC 40010-1 MotionDeviceType, common subset). */
typedef struct
{
    const char *manufacturer;                   ///< Manufacturer (LocalizedText -> String).
    const char *model;                          ///< Model (LocalizedText -> String).
    const char *product_code;                   ///< ProductCode (String).
    const char *serial_number;                  ///< SerialNumber (String).
    RoboticsMotionDeviceCategory category;      ///< MotionDeviceCategory.
    embed_bool on_path;                         ///< ParameterSet.OnPath.
    embed_bool in_control;                      ///< ParameterSet.InControl.
    double speed_override;                      ///< ParameterSet.SpeedOverride (%).
    embed_u32 axis_count;                       ///< number of Axes exposed (<= PROTOCORE_ROBOTICS_AXES).
    RoboticsAxis axes[PROTOCORE_ROBOTICS_AXES]; ///< the axes (axes[0..axis_count-1] are live).
} RoboticsMotionDevice;

/**
 * @brief The whole MotionDeviceSystem the server exposes. Own it in your sketch and refresh its fields
 *        each loop from your robot I/O. The robotics resolvers read straight out of it (no copy). String
 *        fields may be null (served as an empty String).
 */
typedef struct
{
    const char *name;              ///< MotionDeviceSystem BrowseName / DisplayName.
    RoboticsMotionDevice device;   ///< the MotionDevice.
    RoboticsController controller; ///< the Controller.
    RoboticsSafetyState safety;    ///< the SafetyState.
} RoboticsMotionDeviceSystem;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    void (*bind)(embed_u8 *, const RoboticsMotionDeviceSystem *);
    void (*install)(embed_u8 *, const RoboticsMotionDeviceSystem *);
} RoboticsNs;
PROTOCORE_NS_LAYOUT(RoboticsNs, bind, install);

/**
 * @brief Bind the MotionDeviceSystem the resolvers serve. mds must outlive .
 * @param work PROTOCORE_ROBOTICS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mds Mds
 */
void protocore_robotics_bind(embed_u8 *work, const RoboticsMotionDeviceSystem *mds);
/**
 * @brief Convenience: bind mds and register both resolvers on the OPC UA .
 * @param work PROTOCORE_ROBOTICS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mds Mds
 */
void protocore_robotics_install(embed_u8 *work, const RoboticsMotionDeviceSystem *mds);

/**
 * @brief The PROTOCORE_ROBOTICS_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_robotics_span(void);

/** @brief Module namespace. */
PROTOCORE_NS RoboticsNs Robotics PROTOCORE_UNUSED = {.bind = protocore_robotics_bind,
                                                     .install = protocore_robotics_install};

EMBED_END_DECLS

#endif // PROTOCORE_ROBOTICS_H
