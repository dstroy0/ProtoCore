# worst.c, and the source of each bench of the sheet. For a bench that is its main.c, which takes the device_bench.h of
# this folder. For a suite of unit tests it is the file that board.py wrote.
get_filename_component(PROTOCORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
get_filename_component(PROTOCORE_NAME "${PROTOCORE_ROOT}" NAME)

# ESP-IDF reads this file one time with no cache, to get its needs. There the sheet has no use.
if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    include("${WORST_SHEET_DIR}/worst.cmake")
endif()

idf_component_register(
    SRCS "worst.c" ${WORST_SOURCES}
    INCLUDE_DIRS "." "${WORST_SHEET_DIR}"
    PRIV_INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../support"
                      "${CMAKE_CURRENT_LIST_DIR}/../../../unit/src/crypto/x509/test_x509"
    REQUIRES "${PROTOCORE_NAME}" unity
)

# Each bench has the function dbench_run, and here each of them gets the name of its bench.
foreach(worst_pair IN ZIP_LISTS WORST_SOURCES WORST_NAMES)
    set_source_files_properties("${worst_pair_0}" PROPERTIES COMPILE_DEFINITIONS "dbench_run=worst_run_${worst_pair_1}")
endforeach()

# The linker takes the two functions of worst.c before the library asks for them.
target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=unity_putc" "-Wl,-u,__cyg_profile_func_enter" "-Wl,-u,__cyg_profile_func_exit")
