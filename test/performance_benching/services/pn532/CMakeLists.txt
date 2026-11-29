# On-device CCOUNT microbenchmark for pn532. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/pn532 set-target esp32s3
#   idf.py -C test/performance_benching/services/pn532 build
#   idf.py -C test/performance_benching/services/pn532 -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_PN532=1
    PROTOCORE_PN532_MAX_DATA=8
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_pn532)
