// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main.c
 * @brief An OPC UA Binary server, as a program of the host on a TAP device: the twin of
 *        examples/L7-Application/OpcUa.
 *
 * The program opens an OPC UA endpoint on TCP/4840. The endpoint has the UA-TCP handshake, a SecureChannel with
 * SecurityPolicy None, a Session, and the Read, Write and Browse services. An HTTP page on port 80 names the endpoint.
 * Namespace 1 holds the variables of this table.
 *
 * ```
 *   ns=1;i=1    Uptime        UInt32, read-only
 *   ns=1;i=2    FreeHeap      UInt32, read-only
 *   ns=1;i=3    Temperature   Double, read-only
 *   ns=1;i=10   Setpoint      UInt32, writable
 *   ns=1;i=20   BoolValue     Boolean, writable
 *   ns=1;i=21   Int32Value    Int32, writable
 *   ns=1;i=22   UInt32Value   UInt32, writable
 *   ns=1;i=23   Int64Value    Int64, writable
 *   ns=1;i=24   UInt64Value   UInt64, writable
 *   ns=1;i=25   FloatValue    Float, writable
 *   ns=1;i=26   DoubleValue   Double, writable
 *   ns=1;i=27   StringValue   String of 31 octets at most, writable
 * ```
 *
 * A Write of the wrong type gets BadTypeMismatch. A String past 31 octets gets BadOutOfRange, and the old value stays.
 * Browse of the Objects folder (ns=0;i=85) lists each variable.
 *
 * The program attaches the TAP device that its first argument names (pctap0 when there is none) and gives interface 0
 * the address 10.77.0.2/24. Each loop moves the clock of the stack to the monotonic clock of the host. Then it runs one
 * pass of the stack, and then the server. SecurityPolicy None has no authentication and no encryption. Run it only on
 * a network that you trust.
 */

#include "ports/host/tap_link.h"

#if defined(__linux__) || defined(_WIN32)

#if defined(__linux__)
#include <time.h> // The monotonic clock and the sleep of POSIX: clock_gettime and nanosleep.
#endif

#include <Arduino.h> // The clock of the stack on the host: millis and set_millis.

#include "cellularum_laboro/cellularum_laboro.h"             // The length of a line of the console: cellul.len.
#include "config/hardware_capabilities/hw_caps_prototypes.h" // The free heap of the platform: protocore_platform_heap_free.
#include "memoria_operor/memoria_operor.h"                   // The copy of a written String: memor.cpy.
#include "ports/host/host_os.h"                              // The console of the program.
#include "ports/idemip/idemip_net.h"                         // The address and the pass of the stack.

#include "protocore.h"            // The server: on_http, begin_http, listen, handle and send_text.
#include "services/opcua/opcua.h" // OPC UA: the handlers of Read, Write and Browse.

/** @brief The address of interface 0 and its mask, in host order: 10.77.0.2/24. */
#define OPCUA_HOST_ADDRESS 0x0A4D0002u
#define OPCUA_HOST_MASK 0xFFFFFF00u

/** @brief The octets of StringValue, without its terminator. */
#define OPCUA_HOST_STRING_MAX 31u

/** @brief The first id and the count of the typed variables, one of each scalar type of the codec. */
#define OPCUA_HOST_TYPED_FIRST 20u
#define OPCUA_HOST_TYPED_COUNT 8u

/** @brief One variable of namespace 1: its id and its browse name. */
typedef struct
{
    uint32_t id;
    const char *name;
} OpcUaHostVariable;

// The variables, in the order of Browse.
static const OpcUaHostVariable VARIABLES[] = {
    {1u, "Uptime"},       {2u, "FreeHeap"},    {3u, "Temperature"},  {10u, "Setpoint"},
    {20u, "BoolValue"},   {21u, "Int32Value"}, {22u, "UInt32Value"}, {23u, "Int64Value"},
    {24u, "UInt64Value"}, {25u, "FloatValue"}, {26u, "DoubleValue"}, {27u, "StringValue"},
};
#define OPCUA_HOST_VARIABLES (sizeof(VARIABLES) / sizeof(VARIABLES[0]))

// The type of each typed variable, by id - OPCUA_HOST_TYPED_FIRST.
static const OpcUaVariantType TYPED[OPCUA_HOST_TYPED_COUNT] = {OPCUA_VAR_BOOL,   OPCUA_VAR_INT32,  OPCUA_VAR_UINT32,
                                                               OPCUA_VAR_INT64,  OPCUA_VAR_UINT64, OPCUA_VAR_FLOAT,
                                                               OPCUA_VAR_DOUBLE, OPCUA_VAR_STRING};

// The values that a client writes. The setpoint starts at 100, as in the sketch.
static struct
{
    uint32_t setpoint;
    OpcUaVariant typed[OPCUA_HOST_TYPED_COUNT];
    char text[OPCUA_HOST_STRING_MAX + 1u];
} s_values;

// Writes @p text to the output of the program.
static void opcua_host_say(const char *text)
{
    const size_t len = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = 256u);
    // Explicit cast narrows the length, which the cap of 256 holds within 32 bits
    (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, text, (uint32_t)len);
}

// The milliseconds of the monotonic clock of the host, modulo 2^32.
static uint32_t opcua_host_now_ms(void)
{
#if defined(_WIN32)
    // Explicit cast keeps the low 32 bits of the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)GetTickCount64();
#else
    struct timespec now = {0};
    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    // Explicit casts keep the low 32 bits. Unsigned arithmetic is modulo 2^32, and so the sum has the low 32 bits of
    // the count, which the clock of the stack reads modulo 2^32
    return (uint32_t)now.tv_sec * 1000u + (uint32_t)(now.tv_nsec / 1000000L);
#endif
}

// Waits about one millisecond, the gap between two loops.
static void opcua_host_gap(void)
{
#if defined(_WIN32)
    Sleep(1u);
#else
    const struct timespec gap = {.tv_sec = 0, .tv_nsec = 1000000};
    (void)nanosleep(&gap, NULL);
#endif
}

// The first values of the variables.
static void opcua_host_values_init(void)
{
    s_values.setpoint = 100u;
    for (uint32_t k = 0; k < OPCUA_HOST_TYPED_COUNT; k++)
    {
        s_values.typed[k].type = TYPED[k];
    }
    s_values.text[0] = 'x';
    s_values.typed[OPCUA_HOST_TYPED_COUNT - 1u].str = s_values.text;
    s_values.typed[OPCUA_HOST_TYPED_COUNT - 1u].str_len = 1;
}

// Read resolver: the value of each variable of namespace 1.
static embed_bool opcua_host_read(uint16_t ns, uint32_t id, uint32_t attribute, OpcUaVariant *out)
{
    if (ns != 1u || attribute != OPCUA_ATTR_VALUE)
    {
        return EMBED_FALSE;
    }
    switch (id)
    {
    case 1u:
        out->type = OPCUA_VAR_UINT32;
        out->u32 = millis() / 1000u;
        return EMBED_TRUE;
    case 2u:
        out->type = OPCUA_VAR_UINT32;
        // Explicit cast keeps the low 32 bits: the variable is a UInt32, as in the sketch
        out->u32 = (uint32_t)protocore_platform_heap_free();
        return EMBED_TRUE;
    case 3u:
        out->type = OPCUA_VAR_DOUBLE;
        out->f64 = 23.5;
        return EMBED_TRUE;
    case 10u:
        out->type = OPCUA_VAR_UINT32;
        out->u32 = s_values.setpoint;
        return EMBED_TRUE;
    default:
        break;
    }
    if (id >= OPCUA_HOST_TYPED_FIRST && id < OPCUA_HOST_TYPED_FIRST + OPCUA_HOST_TYPED_COUNT)
    {
        *out = s_values.typed[id - OPCUA_HOST_TYPED_FIRST];
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// Write resolver: a writable variable takes a value of its own type. A String past OPCUA_HOST_STRING_MAX octets fails
// and changes nothing.
static uint32_t opcua_host_write(uint16_t ns, uint32_t id, uint32_t attribute, const OpcUaVariant *value)
{
    if (ns != 1u || attribute != OPCUA_ATTR_VALUE)
    {
        return OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
    }
    if (id == 10u)
    {
        if (value->type != OPCUA_VAR_UINT32)
        {
            return PROTOCORE_UA_BAD_TYPE_MISMATCH;
        }
        s_values.setpoint = value->u32;
        return OPCUA_STATUS_GOOD;
    }
    if (id < OPCUA_HOST_TYPED_FIRST || id >= OPCUA_HOST_TYPED_FIRST + OPCUA_HOST_TYPED_COUNT)
    {
        // Uptime, FreeHeap and Temperature are read-only. Each other id names no variable.
        return (id >= 1u && id <= 3u) ? OPCUA_STATUS_BAD_NOT_WRITABLE : OPCUA_STATUS_BAD_NODE_ID_UNKNOWN;
    }
    OpcUaVariant *const held = &s_values.typed[id - OPCUA_HOST_TYPED_FIRST];
    if (value->type != held->type)
    {
        return PROTOCORE_UA_BAD_TYPE_MISMATCH;
    }
    if (value->type != OPCUA_VAR_STRING)
    {
        *held = *value;
        return OPCUA_STATUS_GOOD;
    }
    // The decoded String points into the receive buffer. Thus the program keeps a copy of its own.
    if (value->str_len > (int32_t)OPCUA_HOST_STRING_MAX)
    {
        return PROTOCORE_UA_BAD_OUT_OF_RANGE;
    }
    // A null String (length -1) and an empty one both keep no octets.
    const size_t len = (value->str_len > 0) ? (size_t)value->str_len : 0u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s_values.text, .src = value->str, .bytes = len);
    s_values.text[len] = '\0';
    held->str = s_values.text;
    held->str_len = value->str_len;
    return OPCUA_STATUS_GOOD;
}

// Browse resolver: the Objects folder (ns=0;i=85) organizes each variable. The server asks for one window of the list
// at a time, and the resolver fills the entries of that window.
static int32_t opcua_host_browse(uint16_t ns, uint32_t id, const OpcUaBrowseWindow *window)
{
    if (ns != 0u || id != 85u)
    {
        return -1;
    }
    for (uint32_t k = 0; k < OPCUA_HOST_VARIABLES; k++)
    {
        OpcUaReference *const out = protocore_opcua_browse_entry(window, k);
        if (!out)
        {
            continue;
        }
        out->ref_type_id = OPCUA_REFTYPE_ORGANIZES;
        out->is_forward = EMBED_TRUE;
        out->target_ns = 1u;
        out->target_id = VARIABLES[k].id;
        out->browse_name_ns = 1u;
        out->browse_name = VARIABLES[k].name;
        out->display_name = VARIABLES[k].name;
        out->node_class = OPCUA_NODECLASS_VARIABLE;
        out->type_def_id = OPCUA_TYPEDEF_BASE_DATA_VARIABLE;
    }
    return (int32_t)OPCUA_HOST_VARIABLES;
}

// The page on port 80: where the endpoint is.
static void handle_root(uint8_t slot, HttpReq *request)
{
    (void)request;
    send_text(slot, 200, "text/plain", "OPC UA on :4840");
}

int main(int argc, char **argv)
{
    const char *const name = argc > 1 ? argv[1] : "pctap0";
    set_millis(opcua_host_now_ms());
    if (!protocore_tap_link_open(name))
    {
        opcua_host_say("opcua: the TAP device did not attach\n");
        return 1;
    }
    (void)protocore_net_set_addr4(OPCUA_HOST_ADDRESS, OPCUA_HOST_MASK, 0u);

    opcua_host_values_init();
    protocore_opcua_set_read_handler(opcua_host_read);
    protocore_opcua_set_write_handler(opcua_host_write);
    protocore_opcua_set_browse_handler(opcua_host_browse);
    listen(4840u, PROTO_OPCUA); // before begin_http, which starts the listeners

    on_http("/", HTTP_GET, handle_root);
    if (begin_http(80, NULL) < 0)
    {
        opcua_host_say("opcua: the server did not start\n");
        return 1;
    }
    opcua_host_say("opcua: the endpoint on 10.77.0.2 port 4840 is ready\n");

    for (;;)
    {
        set_millis(opcua_host_now_ms());
        protocore_net_pass();
        handle();
        opcua_host_gap();
    }
}

#endif // __linux__ || _WIN32
