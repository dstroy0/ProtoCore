# Shared ESP-IDF project setup for every on-device CCOUNT microbenchmark under
# performance_benching/. Each feature's own CMakeLists.txt sets its PROTOCORE_ENABLE_* switches with
# add_compile_definitions(), includes this file, then calls project().

# CMAKE_CURRENT_LIST_DIR is this file's own directory, performance_benching/common, whatever depth
# the including bench sits at. Thus the repo root is three levels up (common/ -> performance_benching/
# -> test/ -> root). It is itself an IDF component. Derived. Thus the checkout folder name is free.
get_filename_component(PROTOCORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
get_filename_component(PROTOCORE_NAME "${PROTOCORE_ROOT}" NAME)

set(EXTRA_COMPONENT_DIRS "${PROTOCORE_ROOT}")

# Plain ESP-IDF: the library's CMakeLists leaves arduino-esp32 out of its REQUIRES under this.
set(PROTOCORE_WITH_ARDUINO OFF CACHE BOOL "" FORCE)
set(ENV{PROTOCORE_WITH_ARDUINO} OFF)

# Build only what a bench reaches. The manifest of the library names arduino-esp32 for each project. Thus the component
# manager is off, and it does not download that dependency tree.
set(ENV{IDF_COMPONENT_MANAGER} 0)
set(COMPONENTS main "${PROTOCORE_NAME}")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
