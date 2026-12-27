# On-device CCOUNT microbenchmark for ntp_service. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/ntp_service set-target esp32s3
#   idf.py -C test/performance_benching/services/ntp_service build
#   idf.py -C test/performance_benching/services/ntp_service -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_NTP=1
    PROTOCORE_ENABLE_UDP=1
    PROTOCORE_ENFORCE_HOST_HEADER=0
    PROTOCORE_ENABLE_STATS=1
    PROTOCORE_ENABLE_METRICS=1
    PROTOCORE_ENABLE_ETAG=1
    PROTOCORE_ENABLE_WEB_TERMINAL=1
    PROTOCORE_HTTP_EMIT_DATE=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_ntp_service)
