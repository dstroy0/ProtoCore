# On-device CCOUNT microbenchmark for link_manager. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/server/link_manager set-target esp32s3
#   idf.py -C test/performance_benching/server/link_manager build
#   idf.py -C test/performance_benching/server/link_manager -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_LINK_MANAGER=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_link_manager)
