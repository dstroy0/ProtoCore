// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// S3 crypto-microbench sketch anchor: the ESP32-S3 (Waveshare S3-POE-ETH) twin of rig_s3_cryptobench.
// The bench is the SHARED ../../src/main_cryptobench.cpp: setup(), loop(), the known answers and the CCOUNT sweep.
// build_s3_cryptobench.sh puts that file into this sketch directory before arduino-cli compiles it. This .ino is
// the anchor that arduino-cli asks for, and defines nothing.
//
// It checks the SHA, AES and RSA engines of src/ports/esp/esp_crypto_engines.c on the die: each KAT line compares one
// operation with a published answer, and the CB lines give the cycles.
//
// The include below is a ROOT library header (src/protocore.h): arduino-cli's dependency finder only indexes a
// library's top-level headers to identify it, so a sketch whose only library includes are subdir paths
// (src/crypto/...) never attaches the library. Pulling one root header in puts the whole src/ tree on the include
// path for every file in this build - including the shared main_cryptobench.cpp staged alongside this anchor.
#include "protocore.h"
