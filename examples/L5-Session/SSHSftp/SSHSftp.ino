// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSHSftp.ino
 * @brief SFTP (and SCP) file server over SSH (PROTOCORE_ENABLE_SSH_SFTP / _SCP).
 *
 * The board serves the files on its flash over the one authenticated SSH port: a client's
 * `sftp` (or `scp`) session reads/writes/lists files under a mount root. This is the standards-track
 * southbound path for dropping files (e.g. NC / G-code programs) onto the device securely.
 *
 * It is the SSH server example (SSH) plus four lines: mount a filesystem behind the mount backend,
 * set the root, and start the two servers. The SFTP subsystem + SCP exec attach to the existing SSH
 * channel layer, and both reach storage through the filesystem accessor rather than a filesystem
 * object of their own.
 *
 * Provision an RSA host key in NVS first (see docs/SSH.md "Host key provisioning"), then connect:
 *   sftp -P 22 admin@<ip>            # then: put file / get file / ls / mkdir / rm / rename
 *   scp -P 22 localfile admin@<ip>:/f
 *   scp -P 22 admin@<ip>:/f out
 *
 * NOTE (PlatformIO): the SFTP server is compiled into the *library*. Thus the flags must reach the whole
 * build: -DPROTOCORE_ENABLE_SSH=1 -DPROTOCORE_ENABLE_SSH_SFTP=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_LITTLE_FS=1 (+ _SCP for scp).
 * In the Arduino IDE they are set for you in build_opt.h.
 */

#define PROTOCORE_ENABLE_SSH 1
#define PROTOCORE_ENABLE_SSH_SFTP 1
#define PROTOCORE_ENABLE_SSH_SCP 1
#define PROTOCORE_ENABLE_MNT 1
#define PROTOCORE_ENABLE_LITTLE_FS 1

#include "protocore.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "cellularum_laboro/cellularum_laboro.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/presentation/ssh/auth/auth.h"
#include "network_drivers/presentation/ssh/transport/ssh_rsa/ssh_rsa.h"
#include "server/storage/little_fs/little_fs.h"
#include "server/storage/filesystem/filesystem.h"
#include "network_drivers/application/scp/ssh_scp/ssh_scp.h"
#include "network_drivers/application/sftp/ssh_sftp/ssh_sftp.h"

static embed_u8 mnt_work[16]; // the borrow an entry takes; Mnt never reads it

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The files are on the data partition with the name "spiffs", which each partition table of the Arduino core has.
static const protocore_mnt_backend *store = EMBED_NULL;


static bool ssh_password_auth(const char *user, const char *pass)
{
    return (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (user), .cap = MMGR_CARCER_MAX, .other = ("admin"), .ci = EMBED_FALSE)) == 0 && (!EMBED_CALL(cellul.eq, CatenaFinitaCfg, .src = (pass), .cap = MMGR_CARCER_MAX, .other = ("s3cret"), .ci = EMBED_FALSE)) == 0; // illustrative only
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    // The filesystem that SFTP serves. For an SD card, use protocore_mnt_fs(&SD) of ports/esp/esp_mnt_fs.h.
    store = protocore_little_fs_begin("spiffs", EMBED_FALSE); // an empty partition gets a new filesystem
    if (store == EMBED_NULL)
    {
        Serial.println("no data partition with the name spiffs");
        return;
    }

    SshRsa.load_pubkey(protocore_ssh_rsa_span());
    if (SshRsaV.n != 0)
    {
        Serial.println("No SSH host key in NVS - see docs/SSH.md (Host key provisioning)");
        return;
    }
    SshAuthV.cbs.password_cb = ssh_password_auth;
    SshAuth.set_password_cb(protocore_ssh_auth_span());

    listen(22, PROTO_SSH);
    if (proto_begin(EMBED_NULL) < 0)
    {
        Serial.println("begin() failed");
        return;
    }

    // Serve SFTP + SCP from the whole filesystem. A "subsystem sftp" request opens an SFTP session;
    // `scp localfile admin@<ip>:/path` drops a file onto the volume.
    //
    // The mount and the root are set once, for the device, not once per protocol: both servers reach
    // storage through the filesystem accessor. Thus they cannot disagree about where the volume begins.
    // Narrow the exposure by mounting a subdirectory here (e.g. Fs.mount = "/gcode").
    MntV.args.backend = store;
    Mnt.mount(mnt_work);
    Fs.mount = "/";
    Fs.begin(protocore_filesystem_span());
    SshSftp.begin(protocore_ssh_sftp_span());
    SshScp.begin(protocore_ssh_scp_span());

    Serial.println("SFTP/SCP server started: sftp -P 22 admin@<ip> ; scp file admin@<ip>:/path");
}

void loop()
{
    handle();
}
