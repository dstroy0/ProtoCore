# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The directories below. A new suite is a new directory and a line here - nothing central holds a
# list of suites. Thus there is nothing else to keep in step.

add_subdirectory(aead)
add_subdirectory(asymmetric)
add_subdirectory(cipher)
add_subdirectory(hash)
add_subdirectory(kdf)
add_subdirectory(mac)
add_subdirectory(pqc)
add_subdirectory(test_ct_eq)
add_subdirectory(test_entropy_source)
add_subdirectory(test_hmac_drbg_error)
add_subdirectory(test_hmac_drbg_vectors)
add_subdirectory(test_sp800_vectors)
add_subdirectory(x509)
