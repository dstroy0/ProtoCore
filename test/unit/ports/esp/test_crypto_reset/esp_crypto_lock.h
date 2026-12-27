// ProtoCore v2.0.4 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The lock of the vendor for the SHA and AES blocks, as test_crypto_reset.c models it.

#ifndef TEST_ESP_CRYPTO_LOCK_H
#define TEST_ESP_CRYPTO_LOCK_H

void esp_crypto_sha_aes_lock_acquire(void);
void esp_crypto_sha_aes_lock_release(void);

#endif // TEST_ESP_CRYPTO_LOCK_H
