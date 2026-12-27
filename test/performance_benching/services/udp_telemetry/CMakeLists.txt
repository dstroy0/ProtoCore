# On-device CCOUNT microbenchmark for udp_telemetry. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/udp_telemetry set-target esp32s3
#   idf.py -C test/performance_benching/services/udp_telemetry build
#   idf.py -C test/performance_benching/services/udp_telemetry -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_UDP=1
    PROTOCORE_ENABLE_UDP_TELEMETRY=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_udp_telemetry)
