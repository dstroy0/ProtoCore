# The bench application component: one C source, the library, and the shared bench macros on the
# include path (performance_benching/common holds device_bench.h).
#
# The name of the library component is the name of the root directory of the repo, for each name of the checkout. Derive
# it the way bench_project.cmake derived the path.
get_filename_component(PROTOCORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../../../.." ABSOLUTE)
get_filename_component(PROTOCORE_NAME "${PROTOCORE_ROOT}" NAME)

idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "." "${CMAKE_CURRENT_LIST_DIR}/../../../../common"
    REQUIRES "${PROTOCORE_NAME}"
)
