# The application component: one C source, and the library as its only requirement.
#
# The name of the library component is the name of the root directory of the repo, for each name of the checkout. Derive
# it the way the project CMakeLists derived the path (main is four levels below the root).
get_filename_component(PROTOCORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
get_filename_component(PROTOCORE_NAME "${PROTOCORE_ROOT}" NAME)

idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    REQUIRES "${PROTOCORE_NAME}"
)
