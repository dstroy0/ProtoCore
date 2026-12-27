// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file TpmSigner.ino
 * @brief A signature service over HTTP with an ML-DSA-65 key that a TPM 2.0 on SPI holds.
 *
 * The routes are those of tpm_signer.h. GET /tpm/pk gives the raw public key. POST /tpm/sign gives the signature of
 * the body. The private key never leaves the TPM.
 *
 * The TPM must implement ML-DSA of TPM 2.0 Library v185: TPM_ALG_MLDSA, TPM2_SignSequenceStart and
 * TPM2_SignSequenceComplete. It sits on the SPI bus of the library, behind the chip select TPM_CS_PIN. For a part on
 * I2C, set the bus of the link to PROTOCORE_TPM_BUS_I2C. The driver then uses the I2C bus of the library at 0x2E.
 *
 * The build flags are in build_opt.h.
 *
 *     curl -s http://<ip>/tpm/pk -o tpm.pk
 *     curl -s --data-binary @firmware.bin http://<ip>/tpm/sign -o firmware.sig
 */

#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"
#include "server/peripherals/spi/spi.h"
#include "tpm_signer.h"

#if !PROTOCORE_ENABLE_TPM
#error "TpmSigner needs the flags of its build_opt.h: PROTOCORE_ENABLE_TPM"
#endif

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The chip select of the TPM.
static const embed_u8 TPM_CS_PIN = 5;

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

    TpmLink link = {};
    link.bus = PROTOCORE_TPM_BUS_SPI;
    link.spi_host = PROTOCORE_SPI_HOST;
    link.cs_pin = TPM_CS_PIN;
    if (!tpm_signer_begin(&link))
    {
        Serial.printf("TPM: no TPM answered, or it refused the key (response code 0x%08lx)\n",
                      (unsigned long)Tpm.response_code(protocore_tpm_span()));
        return;
    }
    Serial.printf("TPM: DID_VID 0x%08lx, ML-DSA-65 key ready\n", (unsigned long)tpm_signer_vendor());
    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_http() failed (error %d)\n", result);
        return;
    }
    Serial.println("Signer started on port 80: ML-DSA-65 in the TPM");
}

void loop()
{
    handle();
}
