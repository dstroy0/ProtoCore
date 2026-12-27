# The program that measures the longest time of each function of the library on an ESP32-S3. It has the ops of the other
# benches of this folder tree, and docs/wcet.md tells what its numbers are.
#
# docs/wcet.md also has the commands. The first writes the sheet, and the build reads it.
cmake_minimum_required(VERSION 3.16)

get_filename_component(WORST_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(WORST_SHEET "build/worst/sheet" CACHE STRING "The folder that board.py --sheet wrote, from the root of the tree")
get_filename_component(WORST_SHEET_DIR "${WORST_SHEET}" ABSOLUTE BASE_DIR "${WORST_ROOT}")
if(NOT EXISTS "${WORST_SHEET_DIR}/worst.cmake")
    message(FATAL_ERROR "${WORST_SHEET_DIR} has no worst.cmake: run board.py --sheet first")
endif()

include("${CMAKE_CURRENT_LIST_DIR}/../common/bench_project.cmake")
project(bench_worst)

# WORST_FLAGS: the switches of all benches of the sheet. Only the library and the benches take them, and thus a new sheet
# does not compile ESP-IDF again.
include("${WORST_SHEET_DIR}/worst.cmake")
idf_component_get_property(worst_library "${PROTOCORE_NAME}" COMPONENT_LIB)
idf_component_get_property(worst_main main COMPONENT_LIB)
target_compile_definitions(${worst_library} PRIVATE ${WORST_FLAGS})
target_compile_definitions(${worst_main} PRIVATE ${WORST_FLAGS})
target_compile_options(${worst_main} PRIVATE -w)

# The arrays of the suites share one memory, because one suite runs at a time. Those sections overlap. The script goes with
# the libraries, because the linker reads it after the script of ESP-IDF.
idf_build_get_property(worst_program EXECUTABLE)
target_link_libraries(${worst_program} PRIVATE "-Wl,-T,${WORST_SHEET_DIR}/worst_shared.ld" "-Wl,--no-check-sections")
set_property(TARGET ${worst_program} APPEND PROPERTY LINK_DEPENDS "${WORST_SHEET_DIR}/worst_shared.ld")

# The functions of the library have a call at the start and at the end. The dependencies have none, and their time is in
# the function that calls them. The functions of ports/esp have none, because ESP-IDF calls them before the program starts.
target_compile_options(${worst_library} PRIVATE -finstrument-functions
                       "-finstrument-functions-exclude-file-list=/include/,/ports/esp/,/components/,/xtensa-esp-elf/")
