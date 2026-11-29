# On-device CCOUNT microbenchmark for sht3x. See test/performance_benching/README.md.
#
#   idf.py -C test/performance_benching/services/sht3x set-target esp32s3
#   idf.py -C test/performance_benching/services/sht3x build
#   idf.py -C test/performance_benching/services/sht3x -p COM7 flash monitor
cmake_minimum_required(VERSION 3.16)

# The whole build gets the feature switches of this bench. Thus they get to the library, and not only to this
# translation unit. Must precede project().
add_compile_definitions(
    PROTOCORE_ENABLE_SHT3X=1
)

include("${CMAKE_CURRENT_LIST_DIR}/../../common/bench_project.cmake")
project(bench_sht3x)
