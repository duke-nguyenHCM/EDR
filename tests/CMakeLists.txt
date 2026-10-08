# Portable unit tests (Linux/macOS/Windows). Requires yaml-cpp.
cmake_minimum_required(VERSION 3.20)
project(bastion_tests CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(yaml-cpp REQUIRED)
add_executable(sigma_tests
    sigma_tests.cpp
    ../src/sigma/sigma.cpp
    ../src/common/text.cpp)
if(TARGET yaml-cpp::yaml-cpp)
  target_link_libraries(sigma_tests PRIVATE yaml-cpp::yaml-cpp)
else()
  target_link_libraries(sigma_tests PRIVATE yaml-cpp)
endif()
if(NOT MSVC)
  target_compile_options(sigma_tests PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()
enable_testing()
add_test(NAME sigma COMMAND sigma_tests ${CMAKE_CURRENT_SOURCE_DIR}/../rules/sigma ${CMAKE_CURRENT_SOURCE_DIR}/sigma_samples.yml)
