// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file protocore.h
 * @brief Layer 7 (Application) - public HTTP routing API.
 *
 * This is the only header that most application code needs to include. It pulls in the full OSI include chain
 * automatically:
 * ```
 *   protocore.h                  (L7 Application)
 *     ├── network_drivers/presentation/presentation.h (L6 Presentation)
 *     │       ├── network_drivers/presentation/http/http_parser/http_parser.h (parser types)
 *     │       └── network_drivers/transport/tcp/tcp.h      (L4 Transport)
 *     │               └── protocore_config.h   (compile-time config)
 *     └── network_drivers/session/session.h      (L5 Session - event drain)
 * ```
 *
 * **Feature flags** - define one of these to 0 before the include, and the build then has none of that feature:
 * ```
 *   #define PROTOCORE_ENABLE_WEBSOCKET    0
 *   #define PROTOCORE_ENABLE_SSE          0
 *   #define PROTOCORE_ENABLE_MULTIPART    0
 *   #define PROTOCORE_ENABLE_FILE_SERVING 0
 *   #define PROTOCORE_ENABLE_AUTH         0
 *   #include <protocore.h>
 * ```
 *
 * **Determinism guarantees**
 * - All buffers are statically allocated; no heap usage after begin().
 * - Every operation has O(1) or O(MAX_ROUTES) worst-case time.
 * - `handle()` is safe to call every Arduino `loop()` iteration.
 *
 * @author   Douglas Quigg (dstroy0)
 * @date     2026
 * @copyright Copyright (C) 2026 Douglas Quigg (dstroy0). AGPL-3.0-or-later WITH AdditionRef-Game-exception.
 */

#ifndef PROTOCORE_H
#define PROTOCORE_H

#include "protocore_config.h" // the entry point: embed_types.h for EMBED_BEGIN_DECLS, before anything uses it

// The whole library is C, and every sketch that includes this header compiles as C++. Thus the declarations below get C
// linkage from here, and not from each header. System and vendor headers state their own; an extern "C" already inside
// one nests harmlessly.
EMBED_BEGIN_DECLS

// Ordered by layer. Thus a header only needs what is above it. A gate is the feature's own
// PROTOCORE_ENABLE_, never a parent's: PROTOCORE_ENABLE_<A>_NEEDS_<B> already makes a child unsettable alone.
#include "shared/log/log.h"
#include "shared/mime/mime.h"

#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/http/auth/auth.h"

// The handles of the transport. Tcp and Udp name the halves, and the halves carry the calls. Thus this file also
// publishes each leaf. None of these reaches the connection pools. protocol.h and the UDP headers carry only what a
// caller sets on a handle. The pool layouts stay in common.h of the transport.
#include "network_drivers/transport/diffserv/diffserv.h"
#include "network_drivers/transport/net_addr/net_addr.h"
#include "network_drivers/transport/tcp/client/client.h"
#include "network_drivers/transport/tcp/protocol/protocol.h"
#include "network_drivers/transport/tcp/server/server.h"
#include "network_drivers/transport/tcp/tcp.h"
#include "network_drivers/transport/udp/client/client.h"
#include "network_drivers/transport/udp/server/server.h"
#include "network_drivers/transport/udp/udp.h"

#include "network_drivers/presentation/http/http.h"
#include "network_drivers/session/session.h"
#include "server/core/worker/worker.h"

#include "network_drivers/presentation/codec/json/json.h"
#include "network_drivers/presentation/presentation.h"
#if PROTOCORE_ENABLE_CBOR
#include "network_drivers/presentation/codec/cbor/cbor.h"
#endif
#if PROTOCORE_ENABLE_MSGPACK
#include "network_drivers/presentation/codec/msgpack/msgpack.h"
#endif
#if PROTOCORE_ENABLE_MULTIPART
#include "network_drivers/presentation/codec/multipart/multipart.h"
#endif
#if PROTOCORE_ENABLE_WEBSOCKET
#include "network_drivers/presentation/http/websocket/websocket.h"
#endif
#if PROTOCORE_ENABLE_SSE
#include "network_drivers/presentation/http/sse/sse.h"
#endif
#if PROTOCORE_ENABLE_TELNET
#include "network_drivers/presentation/telnet/telnet.h"
#endif
#if PROTOCORE_ENABLE_SSH
#include "network_drivers/presentation/ssh/app/client/client.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/connection/connection.h"
#include "network_drivers/presentation/ssh/ssh.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h"
#endif

// This header uses embed_word, embed_u8 and embed_i64 in its own signatures. Thus it names their headers itself. It
// does not depend on an include above that pulls them in by chance.

// ---------------------------------------------------------------------------
// Every service API, surfaced here
// ---------------------------------------------------------------------------
//
// protocore.h is the single header that an application includes. Thus the application can get to every service of the
// library from it. A feature the build did not enable costs nothing: each service header carries its own
// PROTOCORE_ENABLE_ guard. Thus a disabled one contributes no declarations and no code.
#include "locus_carcerum/locus_carcerum.h"
#include "network_drivers/application/dns/dial/dial.h"
#include "network_drivers/application/dns/dns/dns.h"
#include "network_drivers/application/dns/dns_resolver/dns_resolver.h"
#include "network_drivers/application/dns/dns_server/dns_server.h"
#include "network_drivers/application/file_serving/file_serving.h"
#include "network_drivers/application/http_range/http_range.h"
#include "network_drivers/application/mdns_adaptive/mdns_adaptive.h"
#include "network_drivers/application/mdns_service/mdns_service.h"
#include "network_drivers/application/ntp_server/ntp_server.h"
#include "network_drivers/application/ntp_service/ntp_service.h"
#include "network_drivers/application/nts/nts.h"
#include "network_drivers/application/ptp/ptp.h"
#include "network_drivers/application/scp/scp/scp.h"
#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"
#include "network_drivers/application/sftp/sftp/sftp.h"
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"
#include "network_drivers/application/smb/ntlm/ntlm.h"
#include "network_drivers/application/smb/ntlmssp/ntlmssp.h"
#include "network_drivers/application/smb/smb2/smb2.h"
#include "network_drivers/application/smb/smb_client/smb_client.h"
#include "network_drivers/application/smb/spnego/spnego.h"
#include "network_drivers/application/ssh_forward/ssh_forward.h"
#include "network_drivers/application/upload_service/upload_service.h"
#include "network_drivers/application/webdav/webdav.h"
#include "network_drivers/datalink/promisc/promisc.h"
#include "network_drivers/datalink/roaming/roaming.h"
#include "network_drivers/network/forward/forward.h"
#include "network_drivers/network/network.h"
#include "network_drivers/physical/radio_power/radio_power.h"
#include "network_drivers/presentation/http/httpcache/httpcache.h"
#include "network_drivers/presentation/http/route/http_route/http_route.h"
#include "network_drivers/transport/happy_eyeballs/happy_eyeballs.h"
#include "network_drivers/transport/proxy_protocol/proxy_protocol.h"
#include "server/clock/clock.h"
#include "server/clock/time_source/time_source.h"
#include "server/core/exc_decoder/exc_decoder.h"
#include "server/core/failsafe/failsafe.h"
#include "server/core/guardrails/guardrails.h"
#include "server/core/logbuf/logbuf.h"
#include "server/core/power_mgmt/power_mgmt.h"
#include "server/core/preempt_queue/preempt_queue.h"
#include "server/core/provisioning_service/provisioning_service.h"
#include "server/core/sleep_sched/sleep_sched.h"
#include "server/net/gateway/gateway.h"
#include "server/net/iface_bridge/iface_bridge/iface_bridge.h"
#include "server/net/iface_bridge/iface_bridge_hw/iface_bridge_hw.h"
#include "server/net/netadapt/netadapt.h"
#include "server/net/relay/relay/relay.h"
#include "server/net/relay/relay_listener/relay_listener.h"
#include "server/net/sockpool/sockpool.h"
#include "server/peripherals/ad9238/ad9238.h"
#include "server/peripherals/ads1115/ads1115.h"
#include "server/peripherals/dmx/dmx.h"
#include "server/peripherals/dshot/dshot.h"
#include "server/peripherals/fdc2214/fdc2214.h"
#include "server/peripherals/hmmd/hmmd.h"
#include "server/peripherals/i2c/i2c.h"
#include "server/peripherals/ina219/ina219.h"
#include "server/peripherals/ld2410/ld2410.h"
#include "server/peripherals/ldc1614/ldc1614.h"
#include "server/peripherals/mpr121/mpr121.h"
#include "server/peripherals/pca9685/pca9685.h"
#include "server/peripherals/pn532/pn532.h"
#include "server/peripherals/rcwl0516/rcwl0516.h"
#include "server/peripherals/rtc/rtc.h"
#include "server/peripherals/sdi12/sdi12.h"
#include "server/peripherals/sen0192/sen0192.h"
#include "server/peripherals/sht3x/sht3x.h"
#include "server/peripherals/spi/spi.h"
#include "server/peripherals/vl53l0x/vl53l0x.h"
#include "server/security/audit_log/audit_log.h"
#include "server/security/auth_lockout/auth_lockout.h"
#include "server/security/csrf/csrf.h"
#include "server/security/forwarded_trust/forwarded_trust.h"
#include "server/security/tls_policy/tls_policy.h"
#include "server/signaling/bus_capture/bus_capture.h"
#include "server/signaling/device_id/device_id.h"
#include "server/signaling/gpio_map/gpio_map.h"
#include "server/signaling/hw_health/hw_health.h"
#include "server/signaling/link_manager/link_manager.h"
#include "server/signaling/signaling/signaling.h"
#include "server/signaling/trace_capture/trace_capture.h"
#include "server/storage/config_io/config_io.h"
#include "server/storage/config_store/config_store.h"
#include "server/storage/filesystem/filesystem.h"
#include "server/storage/hotswap/hotswap.h"
#include "server/storage/mnt/mnt.h"
#include "server/storage/partition_monitor/partition_monitor.h"
#include "server/storage/wearlevel/wearlevel.h"
#include "server/update/ota_rollback/ota_rollback.h"
#include "server/update/ota_service/ota_service.h"
#include "server/web/dashboard/dashboard.h"
#include "server/web/edge_cache/edge_cache/edge_cache.h"
#include "server/web/edge_cache/edge_cache_proxy/edge_cache_proxy.h"
#include "server/web/edge_cache/edge_cache_sd/edge_cache_sd.h"
#include "server/web/edge_cache/edge_fetch/edge_fetch.h"
#include "server/web/edge_cache/edge_mesh/edge_mesh.h"
#include "server/web/spa_router/spa_router.h"
#include "server/web/web_terminal/web_terminal.h"
#include "services/energy/c37118/c37118.h"
#include "services/energy/dnp3/dnp3.h"
#include "services/energy/goose/goose.h"
#include "services/energy/iccp/iccp.h"
#include "services/energy/iec60870/iec60870.h"
#include "services/energy/mms/mms.h"
#include "services/energy/openadr/openadr.h"
#include "services/energy/sep2/sep2.h"
#include "services/energy/sunspec/sunspec.h"
#include "services/fieldbus/ads/ads.h"
#include "services/fieldbus/bacnet/bacnet.h"
#include "services/fieldbus/canopen/canopen.h"
#include "services/fieldbus/cclink/cclink.h"
#include "services/fieldbus/cia402/cia402.h"
#include "services/fieldbus/cip/cip.h"
#include "services/fieldbus/cotp/cotp.h"
#include "services/fieldbus/devicenet/devicenet.h"
#include "services/fieldbus/df1/df1.h"
#include "services/fieldbus/directnet/directnet.h"
#include "services/fieldbus/enip/enip.h"
#include "services/fieldbus/fins/fins.h"
#include "services/fieldbus/hart/hart.h"
#include "services/fieldbus/hostlink/hostlink.h"
#include "services/fieldbus/interbus/interbus.h"
#include "services/fieldbus/iolink/iolink.h"
#include "services/fieldbus/j1939/j1939.h"
#include "services/fieldbus/lonworks/lonworks.h"
#include "services/fieldbus/mbplus/mbplus.h"
#include "services/fieldbus/mbus/mbus.h"
#include "services/fieldbus/melsec/melsec.h"
#include "services/fieldbus/modbus/modbus/modbus.h"
#include "services/fieldbus/modbus/modbus_master/modbus_master.h"
#include "services/fieldbus/powerlink/powerlink.h"
#include "services/fieldbus/profibus/profibus.h"
#include "services/fieldbus/profinet/profinet.h"
#include "services/fieldbus/rawl2/rawl2.h"
#include "services/fieldbus/s7comm/s7comm.h"
#include "services/fieldbus/sercos/sercos.h"
#include "services/fieldbus/simatic/simatic.h"
#include "services/fieldbus/snp/snp.h"
#include "services/file_transfer/ftp/ftp/ftp.h"
#include "services/file_transfer/ftp/ftp_session/ftp_session.h"
#include "services/file_transfer/http_delivery/http_delivery.h"
#include "services/instrumentation/gpib/gpib.h"
#include "services/instrumentation/hislip/hislip.h"
#include "services/instrumentation/scpi/scpi.h"
#include "services/instrumentation/vxi11/vxi11.h"
#include "services/iot/amqp/amqp.h"
#include "services/iot/cloudevents/cloudevents.h"
#include "services/iot/coap/coap/coap.h"
#include "services/iot/coap/coaps/coaps.h"
#include "services/iot/coap/coaps_server/coaps_server.h"
#include "services/iot/dds/dds.h"
#include "services/iot/graphql/graphql.h"
#include "services/iot/grpcweb/grpcweb.h"
#include "services/iot/lwm2m/lwm2m_tlv/lwm2m_tlv.h"
#include "services/iot/mqtt/mqtt/mqtt.h"
#include "services/iot/mqtt/mqtt_sn/mqtt_sn.h"
#include "services/iot/nats/nats.h"
#include "services/iot/protobuf/protobuf.h"
#include "services/iot/redis_resp/redis_resp.h"
#include "services/iot/senml/senml.h"
#include "services/iot/sparkplug/sparkplug.h"
#include "services/iot/statsd/statsd.h"
#include "services/iot/stomp/stomp.h"
#include "services/iot/telemetry/telemetry.h"
#include "services/iot/udp_telemetry/udp_telemetry.h"
#include "services/iot/wamp/wamp.h"
#include "services/iot/xmpp/xmpp.h"
#include "services/machine_tool/atc/atc.h"
#include "services/machine_tool/dnc/dnc/dnc.h"
#include "services/machine_tool/dnc/dnc_stream/dnc_stream.h"
#include "services/machine_tool/fanuc_j519/fanuc_j519.h"
#include "services/machine_tool/focas/focas.h"
#include "services/machine_tool/haas_mdc/haas_mdc.h"
#include "services/machine_tool/lsv2/lsv2.h"
#include "services/machine_tool/mtconnect/mtconnect.h"
#include "services/machine_tool/packml/packml.h"
#include "services/machine_tool/safety_scl/safety_scl.h"
#include "services/net/flow_export/flow_export.h"
#include "services/net/http_client/http_client.h"
#include "services/net/smtp/smtp.h"
#include "services/net/snmp/snmp_agent/snmp_agent.h"
#include "services/net/snmp/snmp_ber/snmp_ber.h"
#include "services/net/snmp/snmp_crypto/snmp_crypto.h"
#include "services/net/snmp/snmp_notify/snmp_notify.h"
#include "services/net/snmp/snmp_v3/snmp_v3.h"
#include "services/net/syslog/syslog.h"
#include "services/net/webhook/webhook.h"
#include "services/net/ws_client/ws_client.h"
#include "services/opcua/models/euromap77/euromap77.h"
#include "services/opcua/models/robotics/robotics.h"
#include "services/opcua/models/umati/umati.h"
#include "services/opcua/opcua.h"
#include "services/opcua/opcua_client/opcua_client.h"
#include "services/radio/ble_gatt/ble_gatt.h"
#include "services/radio/cc1101/cc1101.h"
#include "services/radio/enocean/enocean.h"
#include "services/radio/espnow/espnow.h"
#include "services/radio/lora/lora.h"
#include "services/radio/nrf24/nrf24.h"
#include "services/radio/radio_sniff/radio_sniff.h"
#include "services/radio/sigfox/sigfox.h"
#include "services/radio/thread/thread.h"
#include "services/radio/wifi_sniffer/wifi_sniffer.h"
#include "services/radio/wisun/wisun.h"
#include "services/radio/zigbee/zigbee.h"
#include "services/radio/zwave/zwave.h"
#include "services/security/ikev2/ikev2/ikev2.h"
#include "services/security/ikev2/ikev2_natt/ikev2_natt.h"
#include "services/security/jwt/jwt.h"
#include "services/security/oauth2/oauth2.h"
#include "services/security/oidc/oidc.h"
#include "services/security/totp/totp.h"
#include "services/southbound/sb_modbus/sb_modbus.h"
#include "services/southbound/southbound/southbound.h"
#include "services/storage/dbm/dbm.h"
#include "services/storage/docstore/docstore.h"
#include "services/storage/sqlite/sqlite_format/sqlite_format.h"
#include "services/storage/wal/wal/wal.h"
#include "services/storage/wal/wal_fs/wal_fs.h"
#include "services/storage/wal/wal_store/wal_store.h"
#include "services/system/control/control.h"
#include "services/system/esp/esp/esp.h"
#include "services/system/esp/ipsec_db/ipsec_db.h"
#include "services/timing_position/gnss/gnss_survey/gnss_survey.h"
#include "services/timing_position/gnss/ntrip_caster/ntrip_caster.h"
#include "services/timing_position/gnss/ntrip_caster_listener/ntrip_caster_listener.h"
#include "services/timing_position/gnss/rtcm3/rtcm3.h"
#include "services/timing_position/nmea0183/nmea0183.h"
#include "services/timing_position/nmea2000/nmea2000.h"
#include "services/timing_position/ubx/ubx.h"
#include "services/transportation/j2735/j2735.h"
#include "services/transportation/nema_ts2/nema_ts2.h"
#include "services/transportation/ntcip/ntcip.h"
#include "services/transportation/ocit/ocit.h"
#include "services/transportation/utmc/utmc.h"
#include "services/transportation/wave/wave.h"

/**
 * @brief Runtime-tunable server parameters.
 *
 * Its declaration can be `const PROGMEM` (flash), or a mutable variable (RAM). Pass a pointer to proto_begin() /
 * begin_http() / begin_tls(), which hand it to Tcp.conn->init().
 */
typedef struct WebServerConfig
{
    /** Milliseconds with no activity before the server closes a connection. */
    embed_u32 conn_timeout_ms;
} WebServerConfig;

/**
 * @brief A storage backend (server/storage/mnt.h), named here only as a pointer.
 *
 * A forward declaration, and not an include, because this API never looks inside one. A mount point takes a backend,
 * and dispatches through its vtable. Thus this file cannot know the implementation of the storage. That can be the
 * vendor filesystem of the board, a RAM pool, or a store of the application. For that reason, the seam is a type of
 * this project, and not a vendor type.
 */
typedef struct protocore_mnt_backend protocore_mnt_backend;

// ---------------------------------------------------------------------------
// HTTP method enumeration
// ---------------------------------------------------------------------------

// HttpMethod is the presentation layer's, declared in network_drivers/presentation/http/http.h.

// ---------------------------------------------------------------------------
// Handler and route types
// ---------------------------------------------------------------------------

/**
 * @brief Callback signature for HTTP request handlers.
 *
 * The callback gets the connection index, and a pointer to the parsed request. Call send_text() or send_empty() from
 * inside the callback to write a response.
 *
 * @param slot_id  Index into the connection pool (0 … MAX_CONNS-1).
 * @param request  Pointer to the parsed HTTP request. Valid only during the
 *                 callback; do not cache this pointer.
 *
 * @note If the callback returns with no call to send_text(), the framework resets the connection automatically, and
 *       sends no response to the client.
 */
// Handler is the HTTP root's, declared in network_drivers/presentation/http/http.h.

/**
 * @brief Resolver for `{{name}}` template placeholders used by send_template().
 *
 * The call gets a placeholder name, and returns the replacement string, or EMBED_NULL for an empty string. The pointer
 * must stay valid for the duration of the send_template() call. The resolver must be deterministic, because the
 * template step calls it two times. The first call sizes the body, and the second writes it.
 */
typedef const char *(*TemplateVar)(const char *name);

/**
 * @brief Per-request access-log callback (see on_request_log()).
 *
 * Invoked once per response with the request method/path, the HTTP status code, and the response body length in bytes.
 * The strings are valid only for the duration of the call. This is a thin hook, and the library does no buffer or
 * format work. Route the data to Serial, syslog, etc. as you think fit.
 */
typedef void (*RequestLogCb)(const char *method, const char *path, int status, int body_len);

/**
 * @brief Outcome of a middleware function (see @ref Middleware).
 *
 * A return of MW_NEXT passes the request to the next middleware in the chain. At the end of the chain, the request goes
 * to the matching route handler. A return of MW_HALT stops the chain, and the route handler does NOT run. Thus a
 * middleware that halts must have already written a response (the dispatcher treats the request as fully handled).
 */
typedef enum
{
    MW_NEXT = 0, ///< Continue to the next middleware / the route handler.
    MW_HALT = 1  ///< Stop dispatch; the middleware already sent a response.
} MwResult;

/**
 * @brief Composable pre-dispatch middleware (see use()).
 *
 * Each registered middleware runs, in registration order, on every request before the route match. It gets the same
 * `(slot_id, request)` pair as a handler. A middleware can inspect the request, or queue response headers
 * (proto_add_response_header()). It can also send a response and return MW_HALT, or continue with MW_NEXT. Middlewares
 * reference the application's server instance the same way handlers do (the global object). Thus they can call
 * send_text() / send_empty() to short-circuit.
 *
 * @param slot_id  Connection index (0 … MAX_CONNS-1).
 * @param request  Parsed request; valid only during the call (do not cache).
 * @return MW_NEXT to continue, MW_HALT to stop (response already sent).
 */
typedef MwResult (*Middleware)(embed_u8 slot_id, HttpReq *request);

// ---------------------------------------------------------------------------
// HttpRoute type discriminator
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// begin() / listen() / restart() result codes
// ---------------------------------------------------------------------------

/**
 * @brief Result codes for listen(), begin(), and restart().
 *
 * Success is a positive value (PROTOCORE_OK). Failures are distinct negative codes. Thus a caller can tell why startup
 * failed.
 */
typedef enum
{
    PROTOCORE_OK = 1,                 ///< Success.
    PROTOCORE_ERR_NO_LISTENERS = -1,  ///< proto_begin() called before any listen() / begin(port).
    PROTOCORE_ERR_LISTENER_FULL = -2, ///< listen(): listener pool (MAX_LISTENERS) is full.
    PROTOCORE_ERR_LISTEN_FAILED = -3  ///< A listener failed to open (bind/listen error).
} protocore_result;

// ---------------------------------------------------------------------------
// Chunked (streaming) response writer
// ---------------------------------------------------------------------------

/**
 * @brief Source callback that produces a chunked response body incrementally.
 *
 * send_chunked() gets it, and calls it again and again until it returns 0. That can be across several server loops,
 * while the TCP send window drains. Each call writes up to @p cap bytes of the next body piece into @p buf, and returns
 * the count. The server adds the HTTP chunk frame (size line + CRLFs + terminator). Keep your position across calls in
 * @p ctx.
 *
 * This pull/generator model lets the server page a body of any size to the socket, in constant memory. The worker never
 * blocks, and the body never stops at the send window.
 *
 * @warning @p ctx must stay valid until the body is fully sent. A body that fits
 * in a single send window finishes during the send_chunked() call, but a larger
 * one resumes on later loops. Thus @p ctx must NOT point at the stack of the caller. Use
 * static / global storage, with a per-connection instance if requests can overlap. Or
 * generate the body from durable state.
 *
 * @param buf  destination for the next body bytes.
 * @param cap  maximum bytes to write into @p buf on this call.
 * @param ctx  caller state pointer, passed through from send_chunked().
 * @return bytes written into @p buf (<= @p cap), or 0 to end the body.
 */
typedef embed_word (*ChunkSource)(embed_u8 *buf, embed_word cap, void *ctx);

// ---------------------------------------------------------------------------
// The server API - flat, one global namespace, no class
// ---------------------------------------------------------------------------
//
// Usage:
//
// ```
//   void handle_api(embed_u8 slot_id, HttpReq *req) { send_text(slot_id, 200, "application/json", "{}"); }
//   void setup()  { Physical.wifi.ssid = "SSID"; Physical.wifi.password = "PW";
//                   Physical.wifi_init(protocore_physical_span());
//                   on("/api", HTTP_GET, handle_api); begin(80); }
//   void loop()   { handle(); }
// ```

/**
 * @brief Run the global middleware chain for a request.
 * @return true if a middleware returned MW_HALT. Then the response is out, and the dispatch must stop. It returns false
 *         to continue to the route match.
 */
embed_bool run_middleware(embed_u8 slot_id, HttpReq *req);

/**
 * @brief Built-in fixed-window rate-limit check (see enable_rate_limit()).
 * @return true if the server rejected the request with 429. Then the response is out, and the dispatch must stop. It
 *         returns false when the rate limit is off, or within budget.
 */
embed_bool rate_limit_check(embed_u8 slot_id);

/**
 * @brief Evaluate whether a route pattern matches a request path.
 *
 * Wildcard routes end with `*`, and the `*` means a prefix match. Exact routes use strcmp.
 *
 * @param route       Null-terminated route pattern.
 * @param is_wildcard True if route ends with `*`.
 * @param req_path    Null-terminated path from the parsed request.
 * @return True if the route matches the request path.
 */

/// @brief Record a response for stats + the access-log hook. Reads method/path from http_pool[slot_id].
void note_response(embed_u8 slot_id, int code, int body_len);

#if PROTOCORE_ENABLE_KEEPALIVE
/**
 * @brief Decide whether the current response should keep the connection alive.
 *
 * Only a request with a clean parse (PARSE_COMPLETE) is eligible. HTTP/1.1 keeps alive unless the client sent
 * `Connection: close`. HTTP/1.0 keeps alive only with `Connection: keep-alive`. On a true return, the request count of
 * the connection goes up by one. The PROTOCORE_KEEPALIVE_MAX_REQUESTS-th request returns false, and thus the server
 * closes the connection deliberately. Always false with keep-alive off.
 */
#endif

/**
 * @brief Finish a response: flush, then close the connection (close path), or keep it for the next request
 *        (keep-alive). Records the response, and resets the HTTP parser in both cases. Addresses the connection by its
 *        index alone, and the transport finds the pcb internally.
 *
 * @param pre_flushed the caller already emitted the final bytes with Tcp.conn->send_flush()
 *        (write+output coalesced into one marshal). Thus skip the redundant flush here.
 */
void protocore_resp_end(embed_u8 slot_id, int code, int body_len, embed_bool keep, embed_bool pre_flushed);

/**
 * @brief The way of an answer to the client. Every writer of a response uses these calls, in this order.
 *
 * A writer builds one head in the form of HTTP/1.1. On an HTTP/2 or HTTP/3 connection the sink of the connection frames
 * the head and the body. On every other connection they go to the transport as they are.
 */
/** @brief Whether an answer can go out on connection @p slot_id. A FALSE dropped its request. */
embed_bool protocore_resp_open(embed_u8 slot_id);
/** @brief Send the head, up to its empty line. @p last tells that no body follows. FALSE: the answer must end. */
embed_bool protocore_resp_head(embed_u8 slot_id, const char *head, embed_word len, embed_bool last);
/** @brief The octets of the body that can go out now. FALSE: the client takes no more, and the answer must end. */
embed_bool protocore_resp_room(embed_u8 slot_id, embed_word *octets);
/** @brief Send octets of the body, and never more than the room. @p last tells that the body ends with them. */
embed_bool protocore_resp_body(embed_u8 slot_id, const void *octets, embed_word len, embed_bool last);
/** @brief End an answer that closes its connection. @p whole tells that all of it went out. No access log entry. */
void protocore_resp_close(embed_u8 slot_id, embed_bool whole);
/** @brief Send out what waits in the transport. */
void protocore_resp_push(embed_u8 slot_id);
/**
 * @brief Refuse a request that only HTTP/1.1 can answer: a WebSocket or an event stream, which take a connection.
 *
 * @return EMBED_TRUE on an HTTP/2 or HTTP/3 connection. The client then has an error that tells it to use HTTP/1.1, and
 *         the request is over. EMBED_FALSE on every other connection, and nothing changes.
 */
embed_bool protocore_resp_needs_http11(embed_u8 slot_id);

/** @brief Send a 100 (Continue) to a client that waits for it before it sends its body (RFC 9110 sec 10.1.1). */
void protocore_resp_continue(embed_u8 slot_id);

/**
 * @brief Resolve the Connection response header and report keep-alive intent.
 *
 * One owner for the keep-alive decision. It returns "Connection: keep-alive\r\n" or "Connection: close\r\n". Through @p
 * keep_out, it tells if the connection stays alive. Always reports close in a build with no keep-alive. An HTTP/2 or
 * HTTP/3 connection has no such header: the text is empty, and the connection stays alive.
 */
const char *protocore_resp_conn_hdr(embed_u8 slot_id, embed_bool *keep_out);

/**
 * @brief Append the shared response trailer to a header buffer that already holds the status line and per-response
 *        headers. The trailer is the CORS block, custom headers, the Connection header, and the blank line at the end.
 *        The parameter @p hlen is the current length, and the call returns the new total length.
 */
int proto_append_resp_trailer(char *buf, embed_word cap, int hlen, embed_u8 slot_id, const char *cl);

/**
 * @brief Answer a request whose own headers do not fit RESP_HDR_BUF_SIZE.
 *
 * The fixed reply 500 of PROTOCORE_RESP_HDR_OVERFLOW goes out, and the connection closes.
 *
 * @param slot_id Connection index.
 */
void protocore_resp_head_refuse(embed_u8 slot_id);

/// @brief Resume a pending chunked response: pull + frame chunks until the send window is full, finish when
/// drained.
void chunk_send_pump(embed_u8 slot_id);

// serve_static_request / serve_file_internal / file_send_pump: file_serving.h

// try_serve_dav / serve_dav_request / dav_send_status / dav_stream_put_*: server/io/webdav_handler.h

/**
 * @brief Find and run the first matching route for the given connection.
 *
 * If CORS is on and the method is OPTIONS, this answers the preflight here with a 204 response. If no route matches,
 * the not-found handler runs, or the server sends a default 404.
 *
 * @param slot_id Connection to dispatch.
 */

/// @brief HttpRoute-selection predicate: true if route @p r is active, its path pattern matches @p req, and its
///        interface filter admits this connection. A match of a param route also captures its path parameters into @p
///        req.

/// @brief Dispatch a route whose path + interface already matched (WS/SSE/STATIC/HTTP + auth).
/// @return true when the response is out, and the caller stops. It returns false to continue the scan of later routes,
///         with @p path_matched / @p allow_buf set for a possible 405.

#if PROTOCORE_ENABLE_CSRF
/// @brief Built-in CSRF gate: serve the `GET /csrf` token endpoint, and enforce a valid `X-CSRF-Token` on every method
///        that changes state. @return true if the response is out.
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
/// @brief Complete (or reject) a ROUTE_WS handshake per RFC 6455 §4.2.1. Always responds.
#endif

#if PROTOCORE_ENABLE_AUTH
/// @brief Enforce the auth of route @p r: lockout gate + Digest/Basic credential check, with the lockout count. @return
///        true if authorized. On failure, the 401/429 is already out.
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
/// @brief Invoke the registered WS message handler for a completed frame on @p ws.
void ws_dispatch_message(const WsConn *ws);
/// @brief Invoke the registered WS close handler for @p ws.
void ws_dispatch_close(const WsConn *ws);
#endif

/**
 * @brief Construct a PC with an empty routing table.
 *
 * All route entries become inactive. CORS is off. The not-found handler is null, and the server then uses the built-in
 * 404 response.
 */

/**
 * @brief Register a port, and begin() then listens on it.
 *
 * Call this before begin() for each port you want the server to accept
 * connections on. The @p proto argument tells the session layer which
 * protocol handler to invoke for events on this port.
 *
 * For the common single-HTTP-port case, prefer `begin(80)` which calls
 * this internally. Use the explicit listen() + begin() form when you
 * need multiple ports (e.g., HTTP on 80 and Telnet on 23).
 *
 * ```
 * server.listen(80, ProtoConn::PROTO_HTTP);
 * server.listen(23, ProtoConn::PROTO_TELNET);
 * server.begin();
 * ```
 *
 * @param port  TCP port to open.
 * @param proto Application protocol; defaults to ProtoConn::PROTO_HTTP.
 * @return the listener id (a non-negative index) on success - pass it to
 *         protocore_relay_publish() / protocore_ssh_forward_begin(); PROTOCORE_ERR_LISTENER_FULL if the pool is
 * full.
 */
embed_i32 listen(embed_u16 port, ProtoConn proto);

/**
 * @brief Initialize all connections, and open all registered listeners.
 *
 * Resets the HTTP parser pool, calls DeterministicAsyncTCP::pool_init(),
 * then calls Tcp.listener->add() for each port registered via listen().
 * Requires at least one prior listen() call. For the common single-port
 * case use begin(port, cfg) instead.
 *
 * @param cfg  Optional runtime configuration. Pass EMBED_NULL for defaults.
 * @return PROTOCORE_OK on success. PROTOCORE_ERR_NO_LISTENERS if there are no registered ports.
 *         PROTOCORE_ERR_LISTEN_FAILED if a listener could not open.
 */
embed_i32 proto_begin(const WebServerConfig *cfg);

/**
 * @brief Convenience overload: register @p port as HTTP, and start to listen.
 *
 * Equivalent to `listen(port); begin(cfg);`. Preserved for backward
 * compatibility with single-port sketches.
 *
 * @param port TCP port to listen on (typically 80).
 * @param cfg  Optional runtime configuration. Pass EMBED_NULL for defaults.
 * @return PROTOCORE_OK on success; a negative protocore_result on failure.
 */
embed_i32 begin_http(embed_u16 port, const WebServerConfig *cfg);

#if PROTOCORE_ENABLE_TLS
/**
 * @brief Load the TLS server credential (call before begin).
 *
 * The key of the TLS 1.3 engine is Ed25519. A @p cert of 32 bytes is the public key, and the engine presents it as an
 * RFC 7250 raw public key. A longer @p cert is the DER of an X.509 certificate whose key is that Ed25519 key (RFC
 * 8410), and the engine presents it. It needs PROTOCORE_ENABLE_X509.
 *
 * A CA between the certificate and the root that the clients trust has a certificate of its own. Put the DER of that
 * certificate directly behind the first one, and each further one behind the certificate that it signed. The clients do
 * not need the root. The message with all of them must fit PROTOCORE_TLS_CONN_MSG_CAP.
 *
 * The engine keeps a pointer to the DER and does not copy it. Thus the DER must stay in place while the listener runs.
 * A TLS listener needs the credential before it can complete a handshake.
 *
 * @param cert     The Ed25519 public key, or the DER of a certificate for it.
 * @param cert_len 32, or the length of the DER.
 * @param key      The Ed25519 seed of that key.
 * @param key_len  32.
 * @return true on success. False where a pointer is EMBED_NULL or @p key_len is not 32. False where the DER does not
 * parse, where its key is not Ed25519, or where its key is not the key of the seed. False where the certificates are
 * out of their order, or do not fit.
 */
embed_bool tls_cert(const embed_u8 *cert, embed_word cert_len, const embed_u8 *key, embed_word key_len);

/**
 * @brief Register a TLS (HTTPS) HTTP listener on @p port (typically 443).
 *
 * Like listen() but connections accepted here run a TLS handshake first.
 * Call tls_cert() first, then begin(). @return PROTOCORE_OK or an error code.
 */
embed_i32 listen_tls(embed_u16 port);

/**
 * @brief Convenience: load cert/key, register a TLS listener, and start.
 *
 * Equivalent to `tls_cert(...); listen_tls(port); begin(cfg);`.
 *
 * @param port     TLS port (typically 443).
 * @param cert     The Ed25519 public key, or the DER of a certificate for it (see tls_cert()).
 * @param cert_len 32, or the length of the DER.
 * @param key      The Ed25519 seed of that key.
 * @param key_len  32.
 * @param cfg      Optional runtime config.
 * @return PROTOCORE_OK on success; a negative code, or PROTOCORE_ERR_LISTEN_FAILED
 * where tls_cert() refused the credential.
 */
embed_i32 begin_tls(embed_u16 port, const embed_u8 *cert, embed_word cert_len, const embed_u8 *key, embed_word key_len,
                    const WebServerConfig *cfg);

#endif // PROTOCORE_ENABLE_TLS

#if PROTOCORE_ENABLE_HTTP3
/**
 * @brief Enable the HTTP/3 (QUIC) server: load its Ed25519 leaf certificate + key, and choose the
 * UDP port. Call it before begin(). begin() then binds the port, and serves HTTP/3 through the same
 * routes as HTTP/1.1 and HTTP/2. The parameter @p cert_der is a DER X.509 leaf. Its public key is
 * the Ed25519 key of @p ed25519_seed (its 32-byte private seed). @return true if stored.
 *
 * Profile: TLS_AES_128_GCM_SHA256 + X25519 + Ed25519. The server refuses a client that offers none of these.
 */
embed_bool protocore_h3_cert(const embed_u8 *cert_der, embed_word cert_len, const embed_u8 ed25519_seed[32],
                             embed_u16 port);

#endif // PROTOCORE_ENABLE_HTTP3

/**
 * @brief Gracefully stop the server.
 *
 * Aborts all active connections, closes the listener, frees the event queue, and resets all HTTP parser entries. The
 * WiFi and TCP/IP stack stay active. Call begin() or restart() to bring the server back up.
 */
void stop(void);

/**
 * @brief Hard-reset all connections and re-open all registered listeners.
 *
 * The same as stop() and then begin(cfg), with the ports and protocols from listen() (or the port of begin(port)). This
 * does not touch the WiFi and TCP/IP stack.
 *
 * A call to restart() before any listen() / begin(port) has no effect, and returns -1.
 *
 * @param cfg Optional new runtime configuration. Pass EMBED_NULL to reuse
 *            the compile-time default (CONN_TIMEOUT_MS).
 */
embed_i32 restart(const WebServerConfig *cfg);

/**
 * @brief Register a route handler.
 *
 * The server matches routes in registration order, and the first match wins. A `*` at the end of @p path makes a prefix
 * match. `"/api/"` with `*` after it matches `"/api/users"`, `"/api/devices"`, etc.
 *
 * @param path     URL path pattern, e.g. `"/api/status"`, or a prefix ending in a `*` wildcard.
 *                 Must be ≤ `MAX_PATH_LEN - 1` characters.
 * @param method   HTTP method this route accepts.
 * @param callback Function that runs when this route matches.
 *
 * @note A registration of more than MAX_ROUTES routes drops the extra routes with no message.
 */
void on_http(const char *path, HttpMethod method, Handler callback);

/**
 * @brief Register a route that only matches on a specific network interface.
 *
 * The same as on(path, method, callback), but the route is invisible unless the request arrived on @p iface. That is
 * protocore_if_kind::PROTOCORE_IF_WIFI_STA or protocore_if_kind::PROTOCORE_IF_WIFI_AP. A request on a different
 * interface goes to other routes / 404. Thus you can, e.g., show a provisioning UI only on the softAP, and the app API
 * only on the station link. Call set_ap_ip() first, because the server needs it to classify connections.
 *
 * @param path     URL path pattern.
 * @param method   HTTP method.
 * @param callback Handler invoked on a match.
 * @param iface    protocore_if_kind::PROTOCORE_IF_WIFI_STA or protocore_if_kind::PROTOCORE_IF_WIFI_AP
 * (protocore_if_kind::PROTOCORE_IF_ANY = no filter).
 */
void on_http_iface(const char *path, HttpMethod method, Handler callback, protocore_if_kind iface);

/**
 * @brief Register a route whose path is a regular expression.
 *
 * The whole request path must match @p pattern (implicitly anchored). The matcher is a small, bounded backtracker with
 * no allocation. It supports `.` (any char), the `*` `+` `?` quantifiers, and character classes `[...]` / `[^...]` with
 * `a-z` ranges. It also supports the shorthands `\d \w \s` (and `\D \W \S`), and `\` to escape a metacharacter. It
 * **captures nothing**, and has no groups `()` or alternation `|`. To capture, use `:name` path parameters (see the
 * other on() overload notes / HttpParser.get_param).
 *
 * RE_MAX_STEPS bounds the match, and it fails closed past that budget.
 *
 * ```
 *   server.on_regex("/sensor/[0-9]+", HTTP_GET, handle_sensor);
 *   server.on_regex("/img/.+\\.png", HTTP_GET, handle_png);
 * ```
 *
 * @param pattern  Regex the full path must match (stored, <= MAX_PATH_LEN-1).
 * @param method   HTTP method.
 * @param callback Handler invoked on a match.
 */
void on_regex(const char *pattern, HttpMethod method, Handler callback);

/**
 * @brief Writes the path of one route and the match modes that its shape sets. The regex and the interface filter
 *        get their inactive defaults.
 *
 * Each registration calls it, and file_serving.c and webdav_handler.c call it for the routes they add. The definition
 * in protocore.c states the full contract.
 *
 * @param r    the route to fill
 * @param path the URL path that the route matches
 */
void fill_route_base(HttpRoute *r, const char *path);

/**
 * @brief Tell the server the softAP IPv4 address for STA/AP route filtering.
 *
 * The server tags each accepted connection protocore_if_kind::PROTOCORE_IF_WIFI_AP when its local IP equals @p ap_ip,
 * and protocore_if_kind::PROTOCORE_IF_WIFI_STA if not. Call it one time after the softAP starts, e.g.
 * `Physical.wifi_ap_ip(protocore_physical_span()); set_ap_ip(Physical.u32);` (already network byte order). Without it,
 * the server treats every connection as protocore_if_kind::PROTOCORE_IF_WIFI_STA.
 *
 * @param ap_ip softAP IPv4 address in network byte order (0 to clear).
 */
void set_ap_ip(embed_u32 ap_ip);

#if PROTOCORE_ENABLE_AUTH
/**
 * @brief Register a route handler protected by HTTP authentication.
 *
 * If the request has no valid credentials, the library sends `401 Unauthorized` with the correct `WWW-Authenticate`
 * challenge. That is `Basic`, or `Digest` with SHA-256 + `qop=auth` per RFC 7616. The callback then does not run.
 *
 * @param path     URL path pattern.
 * @param method   HTTP method.
 * @param callback Handler invoked only on successful authentication.
 * @param auth_realm WWW-Authenticate protection space that the browser shows.
 * @param user     Required username.
 * @param pass     Required password.
 * @param digest   When true, use Digest authentication instead of Basic.
 */
void on_http_auth(const char *path, HttpMethod method, Handler callback, const char *auth_realm, const char *user,
                  const char *pass, embed_bool digest);
#endif // PROTOCORE_ENABLE_AUTH

// serve_file / serve_static: file_serving.h

#if PROTOCORE_ENABLE_WEBDAV
/**
 * @brief Mount a filesystem subtree as a WebDAV share (RFC 4918).
 *
 * Registers a wildcard route. Thus the server handles every request under @p url_prefix as WebDAV against @p fs_root on
 * the mounted volume. The supported methods are OPTIONS, PROPFIND (Depth 0/1), GET, HEAD, PUT, DELETE, MKCOL, COPY and
 * MOVE, and advisory LOCK/UNLOCK. A client such as rclone, cadaver, curl, or a mounted network drive can browse and
 * edit files. The server appends the request path after the prefix to @p fs_root, and rejects paths with `..` in them.
 *
 * Limits (see PROTOCORE_ENABLE_WEBDAV): PUT buffers the body, with BODY_BUF_SIZE as its bound. COPY handles
 * files, and not collections. Locks are advisory: the server issues them, and does not enforce them. The server does
 * not support PROPPATCH. Add per-route auth and HTTPS before you show a writable share.
 *
 * ```
 * server.dav("/dav", EMBED_NULL, "/dav");   // dav://<ip>/dav -> /dav on the board's own storage
 * ```
 *
 * @param url_prefix URL prefix to mount (with or without a `*` at the end).
 * @param file_sys   Backend to serve from; EMBED_NULL uses the mounted backend (that of the board).
 * @param fs_root    Subtree on that backend (persistent string).
 */
void dav(const char *url_prefix, const protocore_mnt_backend *file_sys, const char *fs_root);
#endif // PROTOCORE_ENABLE_WEBDAV

/**
 * @brief Register a fallback handler for requests that match no route.
 *
 * It runs in place of the built-in 404, when no route matches. The callback may call send_text() to return a custom
 * error page.
 *
 * @param callback Handler to invoke on a 404 condition.
 */
void on_not_found(Handler callback);

/**
 * @brief Install a per-request access-log callback (one hook, no buffer).
 *
 * @p cb runs one time for each response, with the method, path, status code, and response body length. Pass EMBED_NULL
 * to remove. See @ref RequestLogCb.
 */
void on_request_log(RequestLogCb cb);

/**
 * @brief Register a middleware to run before the dispatch of every request.
 *
 * Middlewares run in registration order (see @ref Middleware), before the route match, and after the built-in
 * rate-limit check. You can register up to MAX_MIDDLEWARE, and the server ignores more calls. Use this to add behavior
 * across all routes, such as a request log, custom auth, header injection, or a feature gate. Such behavior does not
 * depend on individual routes.
 *
 * ```
 *   static MwResult log_mw(embed_u8 slot, HttpReq *req) {
 *       Serial.printf("%s %s\n", req->method, req->path);
 *       return MW_NEXT;                  // fall through to the handler
 *   }
 *   server.use(log_mw);
 * ```
 *
 * @param mw Middleware function pointer (must not be EMBED_NULL).
 */
void use(Middleware mw);

/**
 * @brief Enable a built-in fixed-window request rate limiter.
 *
 * Counts all inbound requests in a sliding fixed window. When more than @p max_requests arrive within @p window_ms, the
 * server answers more requests in that window with `429 Too Many Requests`, plus a `Retry-After` header. It does not
 * dispatch them. The check runs before the middleware chain and route matching. Thus it bounds work under flood.
 *
 * The state is a few per-server counters (no heap, no per-IP table). It is a global throttle for a small device behind
 * a trusted LAN. For connection-level flood defense, see also `PROTOCORE_ENABLE_ACCEPT_THROTTLE`.
 *
 * @param max_requests Requests allowed per window. Pass 0 to disable.
 * @param window_ms    Window length in milliseconds (must be > 0).
 */
void enable_rate_limit(embed_u16 max_requests, embed_u32 window_ms);

#if PROTOCORE_ENABLE_STATS
/**
 * @brief Send a JSON runtime-stats snapshot and close the connection.
 *
 * Body: uptime_ms, total requests, 2xx/4xx/5xx counts, active connections in the pool, and free heap (on ESP32). Wire
 * it to a route:
 * ```
 *   server.on("/stats", HTTP_GET, [](embed_u8 id, HttpReq *) { server.stats(id); });
 * ```
 *
 * @param slot_id Connection to respond on.
 */
void stats(embed_u8 slot_id);
#endif

#if PROTOCORE_ENABLE_METRICS
/**
 * @brief Respond with runtime metrics in Prometheus text exposition format.
 *
 * Convenience for a `/metrics` route. It writes the stats counters as Prometheus gauges/counters (Content-Type
 * `text/plain; version=0.0.4`). Thus a Prometheus server can scrape the device.
 * ```
 *   server.on("/metrics", HTTP_GET, [](embed_u8 id, HttpReq *) { server.metrics(id); });
 * ```
 *
 * @param slot_id Connection to respond on.
 */
void metrics(embed_u8 slot_id);
#endif

/**
 * @brief Enable CORS, and build the Access-Control headers in advance.
 *
 * After this call, every response from send_text() and send_empty() includes the CORS headers. The server answers
 * OPTIONS requests with 204 automatically, as the preflight short-circuit.
 *
 * @param origin `Access-Control-Allow-Origin` value, e.g. `"*"` or
 *               `"https://example.com"`. Pass `""` to disable CORS.
 */
void set_cors(const char *origin);

/**
 * @brief Set the `Cache-Control` header emitted for static files.
 *
 * Applies to serve_file() / serve_static() responses (beside the ETag). Thus
 * browsers can cache assets and revalidate cheaply with `If-None-Match`.
 * Examples: `"no-cache"` (cache but always revalidate), `"max-age=3600"`,
 * `"public, max-age=31536000, immutable"`. Pass `""` / `EMBED_NULL` to disable.
 *
 * @param value `Cache-Control` directive, or empty/null to emit no header.
 */
void set_cache_control(const char *value);

#if PROTOCORE_ENABLE_HTTP_DELIVERY
/**
 * @brief Set `Cache-Control` to an RFC 5861 stale-while-revalidate policy.
 *
 * Writes `public, max-age=N, stale-while-revalidate=M` on served files. Within `max_age_s`, a client uses its copy
 * directly. For `swr_s` after that, it can show the stale copy *and* refresh it in the background. Thus a sleepy or
 * busy device never blocks the page, and the next visitor gets the fresh copy. Pass `swr_s` 0 for a plain `max-age`.
 *
 * @return true if the build and the apply of the directive succeeded.
 */
embed_bool set_cache_control_swr(embed_u32 max_age_s, embed_u32 swr_s);
#endif

/**
 * @brief Drive the server - call every Arduino `loop()` iteration.
 *
 * On ESP32, `begin()` starts the server worker task(s) (see PROTOCORE_WORKER_COUNT), which run the pipeline on their
 * own core. `handle()` is then a no-op, and your `loop()` is free for application code. On host builds, and if no
 * worker task runs, `handle()` drives one service iteration inline. Thus current sketches and the native tests work
 * with no change.
 *
 * One service iteration (see service_once()):
 * 0. Stamps the clock (`Clock.ms`). Thus every step below measures against one instant. A caller that needs the live
 *    value reads the source again.
 * 1. Calls `DeterministicAsyncTCP::check_timeouts()` to kill stale
 *    connections.
 * 2. Drains the event queue (connections, data, disconnects, errors).
 * 3. Scans all connections for `PARSE_COMPLETE` requests, and dispatches them to the matching route handler.
 * 4. Auto-sends 400 for each connection stuck in `PARSE_ERROR`.
 * 5. Auto-sends 413 for each connection stuck in `PARSE_ENTITY_TOO_LARGE`.
 * 6. Auto-sends 414 for each connection stuck in `PARSE_URI_TOO_LONG`, 501 for `PARSE_NOT_IMPLEMENTED`, and 505
 *    for `PARSE_BAD_VERSION`.
 *
 * Thread note: while the worker task runs, route/WS/SSE handlers run in the worker task. Do server I/O from handlers. A
 * push from `loop()`, e.g. an SSE broadcast on a timer, runs concurrently with the worker. Use protocore_defer_slot()
 * for such a push.
 */
void handle(void);

/**
 * @brief Run exactly one service iteration for worker @p worker_id (the body
 *        driven by that worker's task, or by handle() when no task is running).
 *
 * Services only the connections that @p worker_id owns. Thus multiple workers run disjoint sets of connections in
 * parallel. At PROTOCORE_WORKER_COUNT=1, worker 0 owns every connection. It is public, because the worker task calls
 * it. Application code calls handle(), and not this.
 */
void service_once(int worker_id);

/**
 * @brief Run @p fn(@p arg) on the worker that owns the connection `slot`.
 *
 * The thread-safe way to push to a connection from outside a handler. Examples are an SSE broadcast, or a ws_send from
 * loop() or a sensor task. A direct call of the send API from another task races the worker that owns the connection.
 * Thus wrap the send in @p fn, and defer it. It then runs single-threaded in the context of the worker that owns the
 * connection. @p arg must stay valid until the callback runs. On host builds (no worker task) it runs inline
 * immediately.
 *
 * @return false if the connection index is invalid, or the defer queue of the worker is full.
 */
embed_bool defer(embed_u8 slot, protocore_deferred_fn fn, void *arg);

/**
 * @brief Send an HTTP response with a body and close the connection.
 *
 * Writes status line, Content-Type, Content-Length, optional CORS headers, and the payload; then calls tcp_close
 * (tcp_abort on failure). Always calls http_reset() at the end, to free the parser entry.
 *
 * @param slot_id      Connection index returned by the router.
 * @param code         HTTP status code (200, 404, 500, …).
 * @param content_type MIME type string, e.g. `"application/json"`.
 * @param payload      Null-terminated response body.
 *
 * @note If the underlying PCB is already free (e.g. after a concurrent timeout), this function only resets the
 *       connection.
 */
void send_text(embed_u8 slot_id, int code, const char *content_type, const char *payload);

/**
 * @brief Send an HTTP response with an explicit-length (possibly binary) body.
 *
 * The same as send_text() above, but with a body length. Thus the body can contain NUL bytes, such as protobuf,
 * gRPC-web frames, octet-stream or images. The single-write limit (65535) bounds @p body_len. Larger bodies need the
 * chunked/file path.
 *
 * @param slot_id      Connection index returned by the router.
 * @param code         HTTP status code.
 * @param content_type MIME type string, e.g. `"application/grpc-web+proto"`.
 * @param body         Response body (may contain NULs); it needs no terminator.
 * @param body_len     Number of body octets.
 */
void send_bin(embed_u8 slot_id, int code, const char *content_type, const embed_u8 *body, embed_word body_len);

/**
 * @brief Send a headers-only HTTP response and close the connection.
 *
 * Equivalent to send_text() with an empty body and Content-Length: 0.
 * Useful for 204 No Content, 304 Not Modified, HEAD responses, and
 * CORS preflight replies.
 *
 * @param slot_id Connection index.
 * @param code    HTTP status code.
 */
void send_empty(embed_u8 slot_id, int code);

/**
 * @brief Send an HTTP redirect (Location header, empty body) and close.
 *
 * Convenience for the common `/`→`/index.html` or canonical-host case.
 *
 * @param slot_id  Connection index.
 * @param code     Redirect status: 301, 302, 303, 307, or 308. The server
 *                 treats each other value as 302 Found.
 * @param location Value for the `Location` response header.
 */
void redirect(embed_u8 slot_id, int code, const char *location);

/**
 * @brief Send a response body with `{{name}}` placeholders substituted.
 *
 * Streams @p tmpl to the client, and replaces each `{{name}}` token with the string from @p resolver (EMBED_NULL →
 * empty). The step never buffers the whole body. It walks the template two times: one time to calculate Content-Length,
 * and one time to write. Thus memory use is constant for each body size. The step writes a `{{` with no matching `}}`,
 * or a name longer than 32 chars, as it is.
 *
 * @param slot_id      Connection index.
 * @param code         HTTP status code.
 * @param content_type Response Content-Type.
 * @param tmpl         Null-terminated template text.
 * @param resolver     Placeholder resolver (see TemplateVar), or EMBED_NULL.
 */
void send_template(embed_u8 slot_id, int code, const char *content_type, const char *tmpl, TemplateVar resolver);

/**
 * @brief Stream a response body of unknown length via chunked transfer.
 *
 * Writes the status line and headers, with `Transfer-Encoding: chunked`, and any CORS / queued custom headers. It then
 * pulls the body from @p source one piece at a time, and adds the chunk frame and the last chunk. The step never
 * buffers the whole body, and the send follows the TCP window. It pages across server loops as the window drains. Thus
 * the output size has no bound, the memory is constant, and a body larger than the send buffer never stops short.
 *
 * This is the complement to send_text(), which needs the full payload first. A HEAD request sends only the headers, and
 * does not call @p source.
 *
 * @param slot_id      Connection index.
 * @param code         HTTP status code.
 * @param content_type Response Content-Type.
 * @param source       Generator that produces the body (must not be EMBED_NULL).
 * @param ctx          Opaque state handed to @p source; see @ref ChunkSource
 *                     for the lifetime requirement (must outlive the response).
 */
void send_chunked(embed_u8 slot_id, int code, const char *content_type, ChunkSource source, void *ctx);

/**
 * @brief Queue a custom response header for the next send on this connection.
 *
 * Call from inside a handler before send_text() / send_empty() / redirect(). The call appends the header to a fixed
 * per-connection buffer (EXTRA_HDR_BUF_SIZE), and the send writes it as it is: `Name: value\r\n`. The call drops a
 * whole header that overflows the buffer, and never cuts a line. The server clears the buffer automatically at the
 * start of each request.
 *
 * @param slot_id Connection index.
 * @param name    Header field name (no `:` or CRLF).
 * @param value   Header field value (no CRLF).
 */
void proto_add_response_header(embed_u8 slot_id, const char *name, const char *value);

/**
 * @brief Queue a `Set-Cookie` response header for the next send on this connection.
 *
 * Emits `Set-Cookie: name=value\r\n`, or `Set-Cookie: name=value; attrs\r\n` when @p attrs is non-null (e.g. `"Path=/;
 * HttpOnly; Max-Age=3600"`). Shares the per-connection buffer with proto_add_response_header().
 *
 * @param slot_id Connection index.
 * @param name    Cookie name.
 * @param value   Cookie value.
 * @param attrs   Optional `;`-separated attribute string, or EMBED_NULL.
 */
void set_cookie(embed_u8 slot_id, const char *name, const char *value, const char *attrs);

/**
 * @brief Discard the queued headers/cookies of this connection.
 *
 * @param slot_id Connection index.
 */
void clear_response_headers(embed_u8 slot_id);

/**
 * @brief Guess a `Content-Type` from a path's file extension.
 *
 * Small static extension→type table for the common web asset types (html, css, js, json, svg, png, jpg, gif, ico, txt,
 * wasm, woff2, …). Case-insensitive on the extension. Falls back to `"application/octet-stream"` when the extension is
 * unknown or absent.
 *
 * @param path  File path or name (e.g. "/css/site.css").
 * @return Static content-type string (never null).
 */
const char *mime_type(const char *path);

#if PROTOCORE_ENABLE_DIAG
/**
 * @brief Send the diagnostic JSON and close the connection.
 *
 * Responds with 200 application/json, with the compile-time feature flags and all capacity constants. Only available
 * with PROTOCORE_ENABLE_DIAG at 1. Turn it off before a production release.
 *
 * @param slot_id Connection index.
 */
void diag(embed_u8 slot_id);
#endif

#if PROTOCORE_ENABLE_WEBSOCKET
// -----------------------------------------------------------------------
// WebSocket API
// -----------------------------------------------------------------------

/**
 * @brief Register a WebSocket upgrade route.
 *
 * When a GET request arrives for @p path with `Upgrade: websocket`, the
 * library performs the RFC 6455 handshake automatically and fires
 * @p on_connect. Subsequent frames fire @p on_message. Closing the
 * connection fires @p on_close.
 *
 * The server answers Ping frames with Pong automatically, and needs no handler.
 *
 * @param path        URL path the client connects to, e.g. `"/ws"`.
 * @param on_connect  Fired once when the handshake completes. May be EMBED_NULL.
 * @param on_message  Fired for each text or binary frame. Must not be EMBED_NULL.
 * @param on_close    Fired when the connection closes. May be EMBED_NULL.
 */
void on_ws(const char *path, WsConnectHandler on_connect, WsMessageHandler on_message, WsCloseHandler on_close);

/**
 * @brief Let only the web pages of some origins open a WebSocket (RFC 6455 sec 10.2).
 *
 * A browser sends the origin of its page with the handshake. Without this setting, a page of any site can open a
 * WebSocket to the device from the browser of a user. With it, a handshake with another origin gets 403, and the
 * connect handler does not run. A client that is not a browser sends no Origin, and its handshake goes on.
 *
 * @param origins one or more origins with a space between them, such as https://app.example.com and
 *                http://192.168.1.50. The text must live as long as the server. EMBED_NULL, or an empty text, takes
 *                each origin.
 * @return EMBED_FALSE when an origin has more than MAX_VAL_LEN - 2 characters. No handshake can match it.
 */
embed_bool set_ws_origin(const char *origins);

/**
 * @brief Send a text frame to a WebSocket client.
 *
 * @param ws_id    Index into ws_pool[] (from the WsConnectHandler or WsMessageHandler).
 * @param text     Null-terminated UTF-8 string to send.
 */
void ws_send_text(embed_u8 ws_id, const char *text);

/**
 * @brief Send a binary frame to a WebSocket client.
 *
 * @param ws_id    Index into ws_pool[].
 * @param data     Payload bytes.
 * @param len      Payload length in bytes; must be <= WS_FRAME_SIZE.
 */
void ws_send_binary(embed_u8 ws_id, const embed_u8 *data, embed_u16 len);

/**
 * @brief Initiate a graceful WebSocket close.
 *
 * Sends a Close frame with WS_CLOSE_NORMAL, and marks the connection WS_CLOSED. The on_close handler fires on the next
 * handle() call.
 *
 * @param ws_id  Index into ws_pool[].
 */
void ws_disconnect(embed_u8 ws_id);
#endif // PROTOCORE_ENABLE_WEBSOCKET

#if PROTOCORE_ENABLE_SSE
// -----------------------------------------------------------------------
// Server-Sent Events API
// -----------------------------------------------------------------------

/**
 * @brief Register a Server-Sent Events endpoint.
 *
 * When a GET request arrives for @p path, the library sends the SSE
 * headers, and keeps the connection open. Then @p on_connect fires.
 * Thus the handler can push a first event with protocore_sse_send().
 *
 * @param path        URL path, e.g. `"/events"`.
 * @param on_connect  Fired when a client subscribes. May be EMBED_NULL.
 */
void on_sse(const char *path, SseConnectHandler on_connect);

/**
 * @brief Push an event to one SSE client.
 *
 * The event goes to the client on @p protocore_sse_id. A name or an id can be EMBED_NULL, and the event then has no
 * such field. The data is necessary, and EMBED_NULL there sends nothing. The data can have several lines, and the
 * client gets them as they are. A name or an id with a line end in it sends nothing.
 *
 * @param protocore_sse_id  Index into protocore_sse_pool[].
 * @param data    Event data string (required).
 * @param event   Optional event name (sets the `event:` field).
 * @param id      Optional event ID (sets the `id:` field).
 */
void protocore_sse_send(embed_u8 protocore_sse_id, const char *data, const char *event, const char *id);

/**
 * @brief Push an event to all connected SSE clients on a given path.
 *
 * Iterates protocore_sse_pool[] and calls protocore_sse_send() for every active client
 * whose path matches @p path.
 *
 * @param path   SSE endpoint path, e.g. `"/events"`.
 * @param data   Event data string.
 * @param event  Optional event name.
 * @param id     Optional event ID.
 */
void protocore_sse_broadcast(const char *path, const char *data, const char *event, const char *id);
#endif // PROTOCORE_ENABLE_SSE

// ---------------------------------------------------------------------------
// Cross-file server API
// ---------------------------------------------------------------------------
//
// The file that owns the state behind each function defines it. Where there is state, the declaration is a reader, and
// never the storage. Thus the owner stays the only writer.

/** @brief Reason phrase for an HTTP status code (e.g. 404 -> "Not Found"). */

/**
 * @brief The fixed reply sent when a response's own headers will not fit RESP_HDR_BUF_SIZE.
 *
 * A header block that stops short has no CRLF at its end. Thus the peer continues to read the body as headers, and the
 * connection loses its sync. Thus a truncation is not possible, and this reply, which always fits, goes out.
 * Connection: close, because the request cannot recover.
 */
extern const char PROTOCORE_RESP_HDR_OVERFLOW[];

/** @brief Length of PROTOCORE_RESP_HDR_OVERFLOW, taken with EMBED_SIZEOF where the array bound is still visible. */
extern const embed_word PROTOCORE_RESP_HDR_OVERFLOW_LEN;

// HttpRoute is from http_route, and that module has a gate. Thus this line must be inside that gate. Without the guard,
// every build without PROTOCORE_ENABLE_HTTP_ROUTE fails for each file that includes the umbrella, and that is the
// default build.
#if PROTOCORE_ENABLE_HTTP_ROUTE
/** @brief Initialize the common fields (path, flags) of a route-table entry from its pattern. */
void fill_route_base(HttpRoute *r, const char *path);
#endif

/** @brief Format @p t as an RFC 1123 GMT date into @p out (cap bytes). For t <= 0, @p out becomes empty. */
// http_rfc1123: file_serving.h

/** @brief True if the request on connection @p slot_id used the HEAD method (send headers, no body). */

/**
 * @brief Whole-path regex match (anchored both ends; bounded by RE_MAX_STEPS, fails closed).
 *
 * The match keeps one place for each character that a quantifier takes. It has room for MAX_PATH_LEN of them, and a
 * text that needs more does not match.
 */
embed_bool regex_match(const char *pattern, const char *path);

// An outbound transfer owns its connection: the poll skips the rest of the pipeline until the body is out. The file
// that runs each kind owns it. Thus no header declares a continuation struct. The poll asks each owner if it holds the
// connection, and does not read its state.

/** @brief True while a chunked response pages out on connection `slot` (owner: server/response.c). */
embed_bool protocore_resp_holds_slot(embed_u8 slot);

/**
 * @brief Name the function that releases what the source of the body in progress holds.
 *
 * It runs one time, at the end of the body: after the last octet, and also when the connection or the stream ends
 * before it. A caller uses this after send_chunked(), while protocore_resp_holds_slot() is true.
 */
void protocore_resp_on_end(embed_u8 slot, void (*gone)(void *ctx));

/** @brief Drop the per-run configuration of this file, and any in-flight chunked send. Callers use
 *         protocore_server_reset(). */
void protocore_resp_reset(void);

/** @brief Drop the middleware chain and the rate-limit window. Callers use
 *         protocore_server_reset(). */
void protocore_middleware_reset(void);

/**
 * @brief Return the server to its start-of-run state: routes, dispatch hooks, registered listeners,
 *        response configuration, and the middleware chain.
 *
 * Firmware has no use for this, because a device configures itself one time and runs. But a test case registers its own
 * routes and handlers. Without a way back to the start, each case gets every route that the earlier cases left.
 *
 * It does NOT touch the connection pool or the parser pool: those belong to transport and the
 * presentation layer, which reset per connection.
 */
void protocore_server_reset(void);

// The header blocks every response carries, owned by server/response.c.

/** @brief True after a non-empty set_cors(). */
embed_bool protocore_resp_cors_enabled(void);
/** @brief The pre-built CORS header block, or "" when CORS is off. */
const char *protocore_resp_cors_header(void);
/** @brief The pre-built Cache-Control line, or "" when unset. */
const char *protocore_resp_cache_control(void);
/** @brief The queued custom headers / cookies of this connection (writable: the step appends to the queue in place). */
char *protocore_resp_extra_hdr(embed_u8 slot);

// protocore_file_holds_slot: file_serving.h

#if PROTOCORE_ENABLE_WEBSOCKET
/**
 * @brief Do the RFC 6455 101 handshake, and give the connection to the WS frame parser.
 *
 * @return 0 when the WebSocket is open. Otherwise the status code of the refusal, which the caller sends. A bad
 *         Sec-WebSocket-Key gives 400 (RFC 6455 sec 4.2.1). An origin that set_ws_origin() does not have gives 403. A
 *         ws_pool[] with no free entry gives 503.
 */
int ws_do_upgrade(const embed_u8 *work, embed_u8 slot_id, const HttpReq *req, embed_u8 route_id);

/** @brief Reject an unsupported Sec-WebSocket-Version with a 426 (RFC 6455 4.2.1) and close. */
void ws_send_version_required(embed_u8 slot_id);
#endif

#if PROTOCORE_ENABLE_SSE
/**
 * @brief Send the SSE 200 headers, and put the connection in server-sent-events mode.
 *
 * @return EMBED_FALSE when no stream is free, or when the connection ended. The function then sends nothing.
 */
embed_bool protocore_sse_do_upgrade(const embed_u8 *work, embed_u8 slot_id, const HttpReq *req, embed_u8 route_id);
#endif

EMBED_END_DECLS

#endif
