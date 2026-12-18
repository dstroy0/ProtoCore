# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# An SFTP and SCP file server over SSH, as a program of the host on a TAP device.
#
#     cmake -S examples/host/SSHSftp -B build/host/SSHSftp
#     cmake --build build/host/SSHSftp

cmake_minimum_required(VERSION 3.16)
project(protocore_host_sshsftp C)

set(PROTOCORE_ENABLE_SSH ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_SSH_SFTP ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_SSH_SCP ON CACHE BOOL "" FORCE)
set(PROTOCORE_ENABLE_MNT ON CACHE BOOL "" FORCE)

# The RAM mount holds the files. A directory takes one entry. The interop peer puts files of up to 8 KiB, and lists a
# directory of 20 files, which needs two NAME answers. Thus the mount holds its limit of 32 entries.
add_compile_definitions(PROTOCORE_MNT_RAM_FILES=32 PROTOCORE_MNT_RAM_FILE_SIZE=16384)

include("${CMAKE_CURRENT_LIST_DIR}/../host_example.cmake")
protocore_host_example(SSHSftp "${CMAKE_CURRENT_LIST_DIR}/main.c")
