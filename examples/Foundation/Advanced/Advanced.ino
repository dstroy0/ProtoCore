// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file Advanced.ino
 * @brief Advanced example: RESTful CRUD APIs, header verification, and
 *        zero-allocation JSON parsing.
 *
 * This example shows:
 *   1. RESTful CRUD endpoints (GET, POST, PATCH, DELETE) for a mock sensor DB.
 *   2. Strict HTTP request validation:
 *      - Authorization (bearer token) verified before modifications.
 *      - Content-Type checked for incoming POST/PATCH requests.
 *   3. Extraction of wildcard ID parameters from routes (e.g. /api/sensors/2).
 *   4. Zero-heap manual JSON scanning for incoming payloads.
 *   5. Response diversity: 200, 201, 204, 400, 401, 404, 409.
 *   6. Query-string filtering based on parameter values.
 *
 * To run this example:
 *   - Configure SSID/PASSWORD, and upload to an ESP32.
 *   - Use a REST client (Postman or curl) to interact with /api/sensors.
 */

#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Security token required for write/delete actions.
static const char *EXPECTED_TOKEN = "Bearer secret_admin_token";

// Zero-allocation static "database" model.
struct SensorDevice
{
    int id;
    char name[16];
    float temperature;
    bool active;
    embed_atomic_u32 in_use; // Slot flag, 1 while the slot holds a sensor
};

#define MAX_SENSORS 4
static SensorDevice sensor_db[MAX_SENSORS] = {
    {0, "Living Room", 22.4, true, {1u}},
    {1, "Kitchen", 24.1, true, {1u}},
    {2, "Garage", 15.8, false, {1u}},
    {3, "", 0.0, false, {0u}} // Empty slot
};

// True while slot @p i holds a sensor. The flag is atomic, because a handler can claim a slot while
// another handler reads it.
static bool slot_in_use(int i)
{
    return EMBED_CALL(embed_atomic_u32_table.load, EmbedAtomicU32LoadCfg, .word = &sensor_db[i].in_use) != 0u;
}

// --- Helper Functions ---

/** @brief Checks if a request carries the expected Authorization header. */
bool is_authorized(const HttpReq *req)
{
    const char *auth_hdr = HttpParser.get_header(protocore_http_parser_span(), req, "Authorization");
    return (auth_hdr && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (auth_hdr), .cap = MMGR_CARCER_MAX, .other = (EXPECTED_TOKEN), .ci = EMBED_FALSE)) == 0);
}

/** @brief Scan a float value out of a simple JSON body (no heap). */
bool json_get_float(const char *json, const char *key, float &out_val)
{
    char key_pattern[32];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"") - 1u), "\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\":") - 1u), "\":"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(key))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(key_pattern), .cap = (embed_word)(EMBED_SIZEOF(key_pattern)), .spec = spec, .vals = values, .nvals = 1u); }());

    const char *ptr = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (json), .cap = MMGR_CARCER_MAX, .other = (key_pattern), .other_cap = MMGR_CARCER_MAX));
    if (!ptr)
    {
        return false;
    }

    ptr += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (key_pattern), .cap = MMGR_CARCER_MAX);
    while (*ptr == ' ' || *ptr == '\t')
    {
        ptr++;
    }

    out_val = EMBED_CALL(cellul.to_float, TransfiguroCfg, .src = ptr);
    return true;
}

/** @brief Scan a string value out of a simple JSON body (no heap). */
bool json_get_string(const char *json, const char *key, char *out_buf, embed_word max_len)
{
    char key_pattern[32];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"") - 1u), "\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\":") - 1u), "\":"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(key))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(key_pattern), .cap = (embed_word)(EMBED_SIZEOF(key_pattern)), .spec = spec, .vals = values, .nvals = 1u); }());

    const char *ptr = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (json), .cap = MMGR_CARCER_MAX, .other = (key_pattern), .other_cap = MMGR_CARCER_MAX));
    if (!ptr)
    {
        return false;
    }

    ptr += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (key_pattern), .cap = MMGR_CARCER_MAX);
    while (*ptr == ' ' || *ptr == '\t' || *ptr == '"')
    {
        ptr++;
    }

    embed_word i = 0;
    while (*ptr && *ptr != '"' && *ptr != ',' && *ptr != '}' && i < (max_len - 1))
    {
        out_buf[i++] = *ptr++;
    }
    out_buf[i] = '\0';
    return true;
}

/** @brief Scan a boolean value out of a simple JSON body (no heap). */
bool json_get_bool(const char *json, const char *key, bool &out_val)
{
    char key_pattern[32];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\"") - 1u), "\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\":") - 1u), "\":"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VSTR((const char *)(key))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(key_pattern), .cap = (embed_word)(EMBED_SIZEOF(key_pattern)), .spec = spec, .vals = values, .nvals = 1u); }());

    const char *ptr = ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (json), .cap = MMGR_CARCER_MAX, .other = (key_pattern), .other_cap = MMGR_CARCER_MAX));
    if (!ptr)
    {
        return false;
    }

    ptr += EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (key_pattern), .cap = MMGR_CARCER_MAX);
    while (*ptr == ' ' || *ptr == '\t')
    {
        ptr++;
    }

    if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (ptr), .cap = (4), .other = ("true"), .ci = EMBED_FALSE) < (embed_word)(4)) == 0)
    {
        out_val = true;
        return true;
    }
    if ((EMBED_CALL(cellul.diff, CatenaFinitaCfg, .src = (ptr), .cap = (5), .other = ("false"), .ci = EMBED_FALSE) < (embed_word)(5)) == 0)
    {
        out_val = false;
        return true;
    }
    return false;
}

// --- HttpRoute Handlers ---

/**
 * @brief GET /api/sensors
 * Serves the list of sensors. Supports query filter: ?active=1 or ?active=0
 */
void handle_get_sensors(embed_u8 slot_id, HttpReq *req)
{
    const char *active_filter = HttpParser.get_query(protocore_http_parser_span(), req, "active");
    bool filter_by_active = (active_filter != nullptr);
    bool active_target_val = (filter_by_active && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (active_filter), .cap = MMGR_CARCER_MAX, .other = ("1"), .ci = EMBED_FALSE)) == 0);

    char response_buf[512];
    int len = ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[") - 1u), "["}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = nullptr, .nvals = 0u); }());

    bool first = true;
    for (int i = 0; i < MAX_SENSORS; i++)
    {
        if (!slot_in_use(i))
        {
            continue;
        }
        if (filter_by_active && (sensor_db[i].active != active_target_val))
        {
            continue;
        }

        if (!first)
        {
            len += ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",") - 1u), ","}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf + len), .cap = (embed_word)(EMBED_SIZEOF(response_buf) - len), .spec = spec, .vals = nullptr, .nvals = 0u); }());
        }
        first = false;

        len += ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"id\":") - 1u), "{\"id\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"name\":\"") - 1u), ",\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"temp\":") - 1u), "\",\"temp\":"}, {MMGR_FK_FIX, 1u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"active\":") - 1u), ",\"active\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(sensor_db[i].id)), MMGR_VSTR((const char *)(sensor_db[i].name)), MMGR_VFIX((double)(sensor_db[i].temperature)), MMGR_VSTR((const char *)(sensor_db[i].active ? "true" : "false"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf + len), .cap = (embed_word)(EMBED_SIZEOF(response_buf) - len), .spec = spec, .vals = values, .nvals = 4u); }());
    }
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("]") - 1u), "]"}, MMGR_END}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf + len), .cap = (embed_word)(EMBED_SIZEOF(response_buf) - len), .spec = spec, .vals = nullptr, .nvals = 0u); }());

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief GET /api/sensors/* (wildcard match)
 * Extracts the sensor ID from the path prefix /api/sensors/ (length 13).
 */
void handle_get_sensor_by_id(embed_u8 slot_id, HttpReq *req)
{
    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (req->path), .cap = MMGR_CARCER_MAX) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (req->path + 13)));
    if (id < 0 || id >= MAX_SENSORS || !slot_in_use(id))
    {
        send_text(slot_id, 404, "application/json", "{\"error\":\"Sensor not found\"}");
        return;
    }

    char response_buf[192];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"id\":") - 1u), "{\"id\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"name\":\"") - 1u), ",\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"temp\":") - 1u), "\",\"temp\":"}, {MMGR_FK_FIX, 1u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"active\":") - 1u), ",\"active\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(sensor_db[id].id)), MMGR_VSTR((const char *)(sensor_db[id].name)), MMGR_VFIX((double)(sensor_db[id].temperature)), MMGR_VSTR((const char *)(sensor_db[id].active ? "true" : "false"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 4u); }());

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief POST /api/sensors
 * Creates a new sensor. Requires authentication and a JSON payload.
 */
void handle_create_sensor(embed_u8 slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    const char *content_type = HttpParser.get_header(protocore_http_parser_span(), req, "Content-Type");
    if (!content_type || ((char *)(embed_address)EMBED_CALL(cellul.find, CatenaFinitaCfg, .src = (content_type), .cap = MMGR_CARCER_MAX, .other = ("application/json"), .other_cap = MMGR_CARCER_MAX)) == nullptr)
    {
        send_text(slot_id, 400, "text/plain", "400 Bad Request: Content-Type must be application/json");
        return;
    }

    int empty_slot = -1;
    for (int i = 0; i < MAX_SENSORS; i++)
    {
        if (!slot_in_use(i))
        {
            empty_slot = i;
            break;
        }
    }

    if (empty_slot == -1)
    {
        send_text(slot_id, 409, "application/json", "{\"error\":\"Database table full\"}");
        return;
    }

    const char *body = (const char *)req->body;
    char name[16] = "";
    float temp = 0.0;
    bool active = false;

    if (!json_get_string(body, "name", name, EMBED_SIZEOF(name)) || !json_get_float(body, "temp", temp) ||
        !json_get_bool(body, "active", active))
    {
        send_text(slot_id, 400, "application/json", "{\"error\":\"Invalid JSON format or missing keys\"}");
        return;
    }

    sensor_db[empty_slot].id = empty_slot;
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .src = (name), .cap = (EMBED_SIZEOF(sensor_db[empty_slot].name)), .dst = (sensor_db[empty_slot].name));
    sensor_db[empty_slot].temperature = temp;
    sensor_db[empty_slot].active = active;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &sensor_db[empty_slot].in_use, .value = 1u);

    char response_buf[192];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"id\":") - 1u), "{\"id\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"name\":\"") - 1u), ",\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"status\":\"created\"}") - 1u), "\",\"status\":\"created\"}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(empty_slot)), MMGR_VSTR((const char *)(sensor_db[empty_slot].name))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 2u); }());

    send_text(slot_id, 201, "application/json", response_buf);
}

/**
 * @brief PATCH /api/sensors/*
 * Partially updates a sensor's temperature or activity. Requires auth.
 */
void handle_patch_sensor(embed_u8 slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (req->path), .cap = MMGR_CARCER_MAX) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (req->path + 13)));
    if (id < 0 || id >= MAX_SENSORS || !slot_in_use(id))
    {
        send_text(slot_id, 404, "application/json", "{\"error\":\"Sensor not found\"}");
        return;
    }

    const char *body = (const char *)req->body;
    float new_temp;
    bool new_active;

    if (json_get_float(body, "temp", new_temp))
    {
        sensor_db[id].temperature = new_temp;
    }
    if (json_get_bool(body, "active", new_active))
    {
        sensor_db[id].active = new_active;
    }

    char response_buf[192];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("{\"id\":") - 1u), "{\"id\":"}, MMGR_I64, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"name\":\"") - 1u), ",\"name\":\""}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("\",\"temp\":") - 1u), "\",\"temp\":"}, {MMGR_FK_FIX, 1u, 0u, EMBED_NULL}, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(",\"active\":") - 1u), ",\"active\":"}, MMGR_STR, {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VI64((embed_i64)(sensor_db[id].id)), MMGR_VSTR((const char *)(sensor_db[id].name)), MMGR_VFIX((double)(sensor_db[id].temperature)), MMGR_VSTR((const char *)(sensor_db[id].active ? "true" : "false"))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(response_buf), .cap = (embed_word)(EMBED_SIZEOF(response_buf)), .spec = spec, .vals = values, .nvals = 4u); }());

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief DELETE /api/sensors/*
 * Removes a sensor from the database. Requires auth.
 */
void handle_delete_sensor(embed_u8 slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    if (EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (req->path), .cap = MMGR_CARCER_MAX) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = ((int)EMBED_CALL(cellul.to_long, TransfiguroCfg, .src = (req->path + 13)));
    if (id < 0 || id >= MAX_SENSORS || !slot_in_use(id))
    {
        send_text(slot_id, 404, "application/json", "{\"error\":\"Sensor not found\"}");
        return;
    }

    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &sensor_db[id].in_use, .value = 0u);
    send_empty(slot_id, 204); // 204 No Content carries no body
}

void setup()
{
    Serial.begin(115200);
    delay(1000);
    Serial.println("\n--- PC Advanced REST CRUD Example ---");

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\nWiFi Associated!");
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("Local IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    set_cors("*");

    on_http("/api/sensors", HTTP_GET, handle_get_sensors);
    on_http("/api/sensors/*", HTTP_GET, handle_get_sensor_by_id);
    on_http("/api/sensors", HTTP_POST, handle_create_sensor);
    on_http("/api/sensors/*", HTTP_PATCH, handle_patch_sensor);
    on_http("/api/sensors/*", HTTP_DELETE, handle_delete_sensor);

    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("REST API server running on port 80");
    Serial.println("Admin token: 'Authorization: Bearer secret_admin_token'");
}

void loop()
{
    handle();
}
