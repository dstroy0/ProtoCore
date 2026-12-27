# On-device CCOUNT microbenchmark for mdns_adaptive. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/mdns_adaptive set-target esp32s3
#   idf.py -C test/performance_benching/services/mdns_adaptive build
#   idf.py -C test/performance_benching/services/mdns_adaptive -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_MDNS=1
    PROTOCORE_ENABLE_PROMISC=1
    PROTOCORE_ENABLE_RADIO_POWER=1
    PROTOCORE_PHYSICAL_HAS_BACKEND=1
    PROTOCORE_ENABLE_UDP=1
    PROTOCORE_ENABLE_MDNS_ADAPTIVE=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_mdns_adaptive)
