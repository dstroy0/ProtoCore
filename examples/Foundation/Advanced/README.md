# Advanced - a RESTful CRUD API

**Layer:** Foundation (lesson) · **Build flags:** none (core features only)

## What this example teaches

This builds a complete REST API for a small "sensor database" in memory. It can list, get one item by id,
create, change part of an item, and remove an item, with real HTTP semantics. That is bearer token auth, a
`Content-Type` check, and a range of status codes.

It is the next step after [Basic](../Basic). It has the same structure: `setup()` registers the routes,
and `loop()` calls `handle()`. But now each handler does useful work.

**A "database" with no heap.** There is no `malloc`, and no container that can grow. The table is a fixed
array of structures, each with an `in_use` slot flag. The library itself uses the same pattern, with only
BSS:

```cpp
struct SensorDevice { int id; char name[16]; float temperature; bool active; bool in_use; };
#define MAX_SENSORS 4
static SensorDevice sensor_db[MAX_SENSORS] = { /* ... */ };
```

Create finds the first `!in_use` slot, and the removal only sets the flag to false. The compile time fixes
the capacity, and thus the behavior under load is predictable.

**Routes by method and path.** The sketch registers the same path for different methods. A `*` at the end
makes a prefix (wildcard) route, for the endpoints of each id:

```cpp
on_http("/api/sensors", HTTP_GET, handle_get_sensors);
on_http("/api/sensors/*", HTTP_GET, handle_get_sensor_by_id);
on_http("/api/sensors", HTTP_POST, handle_create_sensor);
on_http("/api/sensors/*", HTTP_PATCH, handle_patch_sensor);
on_http("/api/sensors/*", HTTP_DELETE, handle_delete_sensor);
```

The handler reads the id from the path after the known prefix (`"/api/sensors/"` is 13 characters). That
is why each handler tests `strlen(req->path) <= 13` before it reads the id:

```cpp
int id = atoi(req->path + 13);   // /api/sensors/2  ->  2
```

**Request checks before a change.** Each write operation checks an `Authorization` header against an
expected bearer token. `POST`/`PATCH` also check the `Content-Type`. They use `http_get_header()`:

```cpp
const char *auth_hdr = http_get_header(req, "Authorization");
return (auth_hdr && strcmp(auth_hdr, EXPECTED_TOKEN) == 0);
```

No token, or a wrong token, is a `401`. A wrong content type is a `400`. A full table is a `409`, and an
unknown id is a `404`. This is the main lesson of the example: select the correct status code for each
failure. Do not return `200` with an error string.

**A JSON scan with no heap.** Small helper functions read each received body by hand, with `strstr`
(`json_get_string` / `json_get_float` / `json_get_bool`). They find `"key":`, and read the value in place,
with no allocation and no parser object:

```cpp
const char *ptr = strstr(json, "\"temp\":");   // locate the key
out_val = (float)atof(ptr + strlen("\"temp\":"));
```

These scan functions, written by hand, make the example complete without other parts. For a real parse,
the library has a JSON reader with no heap (`json_get_*`). See [Json](../../L6-Presentation/Json).

**Responses with no body.** `DELETE` returns `204 No Content` with `send_empty(slot_id, 204)`: a status
line and headers, with no body.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --lib="." examples/Foundation/Advanced/Advanced.ino
```

Set `SSID`/`PASSWORD`, flash, then drive the API with `curl` (the write calls
need the token):

```sh
curl http://<ip>/api/sensors
curl "http://<ip>/api/sensors?active=1"          # query filter
curl http://<ip>/api/sensors/1
curl -X POST http://<ip>/api/sensors \
  -H "Authorization: Bearer secret_admin_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Attic","temp":19.5,"active":true}'
curl -X PATCH http://<ip>/api/sensors/1 \
  -H "Authorization: Bearer secret_admin_token" -d '{"temp":25.0}'
curl -X DELETE http://<ip>/api/sensors/2 -H "Authorization: Bearer secret_admin_token"
```

## Annotated source

The complete sketch ([`Advanced.ino`](Advanced.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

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
    return (auth_hdr && strcmp(auth_hdr, EXPECTED_TOKEN) == 0);
}

/** @brief Scan a float value out of a simple JSON body (no heap). */
bool json_get_float(const char *json, const char *key, float &out_val)
{
    char key_pattern[32];
    snprintf(key_pattern, sizeof(key_pattern), "\"%s\":", key);

    const char *ptr = strstr(json, key_pattern);
    if (!ptr)
    {
        return false;
    }

    ptr += strlen(key_pattern);
    while (*ptr == ' ' || *ptr == '\t')
    {
        ptr++;
    }

    out_val = (float)atof(ptr);
    return true;
}

/** @brief Scan a string value out of a simple JSON body (no heap). */
bool json_get_string(const char *json, const char *key, char *out_buf, size_t max_len)
{
    char key_pattern[32];
    snprintf(key_pattern, sizeof(key_pattern), "\"%s\":", key);

    const char *ptr = strstr(json, key_pattern);
    if (!ptr)
    {
        return false;
    }

    ptr += strlen(key_pattern);
    while (*ptr == ' ' || *ptr == '\t' || *ptr == '"')
    {
        ptr++;
    }

    size_t i = 0;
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
    snprintf(key_pattern, sizeof(key_pattern), "\"%s\":", key);

    const char *ptr = strstr(json, key_pattern);
    if (!ptr)
    {
        return false;
    }

    ptr += strlen(key_pattern);
    while (*ptr == ' ' || *ptr == '\t')
    {
        ptr++;
    }

    if (strncmp(ptr, "true", 4) == 0)
    {
        out_val = true;
        return true;
    }
    if (strncmp(ptr, "false", 5) == 0)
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
void handle_get_sensors(uint8_t slot_id, HttpReq *req)
{
    const char *active_filter = HttpParser.get_query(protocore_http_parser_span(), req, "active");
    bool filter_by_active = (active_filter != nullptr);
    bool active_target_val = (filter_by_active && strcmp(active_filter, "1") == 0);

    char response_buf[512];
    int len = snprintf(response_buf, sizeof(response_buf), "[");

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
            len += snprintf(response_buf + len, sizeof(response_buf) - len, ",");
        }
        first = false;

        len += snprintf(response_buf + len, sizeof(response_buf) - len,
                        "{\"id\":%d,\"name\":\"%s\",\"temp\":%.1f,\"active\":%s}", sensor_db[i].id, sensor_db[i].name,
                        sensor_db[i].temperature, sensor_db[i].active ? "true" : "false");
    }
    snprintf(response_buf + len, sizeof(response_buf) - len, "]");

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief GET /api/sensors/* (wildcard match)
 * Extracts the sensor ID from the path prefix /api/sensors/ (length 13).
 */
void handle_get_sensor_by_id(uint8_t slot_id, HttpReq *req)
{
    if (strlen(req->path) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = atoi(req->path + 13);
    if (id < 0 || id >= MAX_SENSORS || !slot_in_use(id))
    {
        send_text(slot_id, 404, "application/json", "{\"error\":\"Sensor not found\"}");
        return;
    }

    char response_buf[192];
    snprintf(response_buf, sizeof(response_buf), "{\"id\":%d,\"name\":\"%s\",\"temp\":%.1f,\"active\":%s}",
             sensor_db[id].id, sensor_db[id].name, sensor_db[id].temperature, sensor_db[id].active ? "true" : "false");

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief POST /api/sensors
 * Creates a new sensor. Requires authentication and a JSON payload.
 */
void handle_create_sensor(uint8_t slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    const char *content_type = HttpParser.get_header(protocore_http_parser_span(), req, "Content-Type");
    if (!content_type || strstr(content_type, "application/json") == nullptr)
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

    if (!json_get_string(body, "name", name, sizeof(name)) || !json_get_float(body, "temp", temp) ||
        !json_get_bool(body, "active", active))
    {
        send_text(slot_id, 400, "application/json", "{\"error\":\"Invalid JSON format or missing keys\"}");
        return;
    }

    sensor_db[empty_slot].id = empty_slot;
    strncpy(sensor_db[empty_slot].name, name, sizeof(sensor_db[empty_slot].name) - 1);
    sensor_db[empty_slot].temperature = temp;
    sensor_db[empty_slot].active = active;
    EMBED_CALL(embed_atomic_u32_table.store, EmbedAtomicU32StoreCfg, .word = &sensor_db[empty_slot].in_use, .value = 1u);

    char response_buf[192];
    snprintf(response_buf, sizeof(response_buf), "{\"id\":%d,\"name\":\"%s\",\"status\":\"created\"}", empty_slot,
             sensor_db[empty_slot].name);

    send_text(slot_id, 201, "application/json", response_buf);
}

/**
 * @brief PATCH /api/sensors/*
 * Partially updates a sensor's temperature or activity. Requires auth.
 */
void handle_patch_sensor(uint8_t slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    if (strlen(req->path) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = atoi(req->path + 13);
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
    snprintf(response_buf, sizeof(response_buf), "{\"id\":%d,\"name\":\"%s\",\"temp\":%.1f,\"active\":%s}",
             sensor_db[id].id, sensor_db[id].name, sensor_db[id].temperature, sensor_db[id].active ? "true" : "false");

    send_text(slot_id, 200, "application/json", response_buf);
}

/**
 * @brief DELETE /api/sensors/*
 * Removes a sensor from the database. Requires auth.
 */
void handle_delete_sensor(uint8_t slot_id, HttpReq *req)
{
    if (!is_authorized(req))
    {
        send_text(slot_id, 401, "text/plain", "401 Unauthorized: Invalid token");
        return;
    }

    if (strlen(req->path) <= 13)
    {
        send_text(slot_id, 400, "text/plain", "Missing sensor ID");
        return;
    }

    int id = atoi(req->path + 13);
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
    uint32_t ip = protocore_physical_egress_ipv4();
    Serial.printf("Local IP: %u.%u.%u.%u\n", (unsigned)(ip & 0xFF), (unsigned)((ip >> 8) & 0xFF),
                  (unsigned)((ip >> 16) & 0xFF), (unsigned)((ip >> 24) & 0xFF));

    set_cors("*");

    on_http("/api/sensors", HTTP_GET, handle_get_sensors);
    on_http("/api/sensors/*", HTTP_GET, handle_get_sensor_by_id);
    on_http("/api/sensors", HTTP_POST, handle_create_sensor);
    on_http("/api/sensors/*", HTTP_PATCH, handle_patch_sensor);
    on_http("/api/sensors/*", HTTP_DELETE, handle_delete_sensor);

    int32_t result = begin_http(80, NULL);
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
```
