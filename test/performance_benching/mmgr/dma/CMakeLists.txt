# On-device CCOUNT microbenchmark for dma. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/mmgr/dma set-target esp32s3
#   idf.py -C test/performance_benching/mmgr/dma build
#   idf.py -C test/performance_benching/mmgr/dma -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    MMGR_ENABLE_DMA=1
    PRAET_CHANNELS=2
    PRAET_SETTLE_MICROS=0
    PRAET_KEEPALIVE_MICROS=1000
    PRAET_RECOVERY=0
    EMBED_CLOCK_HZ=240000000
    EMBED_CLOCK_SOURCE=0
    EMBED_CLOCK_CORE=0
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_dma)
