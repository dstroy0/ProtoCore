# On-device CCOUNT microbenchmark for http_delivery. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/http_delivery set-target esp32s3
#   idf.py -C test/performance_benching/services/http_delivery build
#   idf.py -C test/performance_benching/services/http_delivery -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_WEB_ASSETS=1
    PROTOCORE_ENABLE_HTTP_DELIVERY=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_http_delivery)
