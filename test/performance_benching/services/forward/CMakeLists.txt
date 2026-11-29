# On-device CCOUNT microbenchmark for forward. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/forward set-target esp32s3
#   idf.py -C test/performance_benching/services/forward build
#   idf.py -C test/performance_benching/services/forward -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_FORWARD=1
    PROTOCORE_FWD_MAX_IFACES=4
    PROTOCORE_FWD_MAX_RULES=4
    PROTOCORE_FWD_MAX_ACL=4
    PROTOCORE_FWD_MAX_ROUTES=4
    PROTOCORE_FWD_INSPECT=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_forward)
