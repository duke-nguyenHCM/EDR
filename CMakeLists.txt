# Bastion Endpoint Security - user-mode components (agent service, CLI, console).
# The kernel driver is built separately with the WDK (src/driver/BastionDrv.vcxproj).
#
#   cmake --preset windows-release
#   cmake --build --preset windows-release
cmake_minimum_required(VERSION 3.21)
project(Bastion VERSION 1.0.0 LANGUAGES C CXX)

if(NOT WIN32)
  message(FATAL_ERROR "The product targets Windows. Portable unit tests live in tests/ (cmake -S tests).")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Static CRT: binaries run without the VC++ redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(BASTION_BUILD_NUMBER "0" CACHE STRING "Fourth version component (CI build number)")

add_compile_definitions(
  BST_VERSION_BUILD=${BASTION_BUILD_NUMBER}
  UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX
  _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A000000
  _CRT_SECURE_NO_WARNINGS)

if(MSVC)
  add_compile_options(/W4 /permissive- /utf-8 /MP /Zi /guard:cf /sdl /Zc:__cplusplus
                      /wd4100 /wd4201 /wd4996)
  add_link_options(/DEBUG /OPT:REF /OPT:ICF /guard:cf /DYNAMICBASE /NXCOMPAT /CETCOMPAT)
endif()

find_package(unofficial-libyara CONFIG REQUIRED)
find_package(yaml-cpp CONFIG REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(LibArchive REQUIRED)

if(TARGET yaml-cpp::yaml-cpp)
  set(YAMLCPP_TARGET yaml-cpp::yaml-cpp)
else()
  set(YAMLCPP_TARGET yaml-cpp)
endif()

# ---------------------------------------------------------------- libraries
add_library(bastion_common STATIC
  src/common/text.cpp
  src/common/winutil.cpp
  src/common/ipc.cpp
  src/common/exploit_protection.cpp)
target_include_directories(bastion_common PUBLIC src)
target_link_libraries(bastion_common PUBLIC nlohmann_json::nlohmann_json shell32 ole32 advapi32)

add_library(bastion_sigma STATIC src/sigma/sigma.cpp)
target_link_libraries(bastion_sigma PUBLIC bastion_common ${YAMLCPP_TARGET})

# ---------------------------------------------------------------- agent service
add_executable(BastionAgent
  src/agent/main.cpp
  src/agent/agent.cpp
  src/agent/config.cpp
  src/agent/driver_client.cpp
  src/agent/file_scan_service.cpp
  src/agent/enrich.cpp
  src/agent/etw_monitor.cpp
  src/agent/etw_network.cpp
  src/agent/telemetry.cpp
  src/agent/ipc_server.cpp
  src/agent/amsi_server.cpp
  src/agent/archive_scanner.cpp
  src/agent/log.cpp
  src/agent/memory_scanner.cpp
  src/agent/process_table.cpp
  src/agent/remediation.cpp
  src/agent/scanner.cpp
  src/agent/storage.cpp
  src/agent/yara_engine.cpp
  src/agent/BastionAgent.rc)
target_link_libraries(BastionAgent PRIVATE
  bastion_common bastion_sigma
  unofficial::libyara::libyara unofficial::sqlite3::sqlite3 LibArchive::LibArchive
  fltlib tdh bcrypt version crypt32 ws2_32 psapi)

# ---------------------------------------------------------------- AMSI provider
# Loaded into every process that uses AMSI: no dependencies beyond Win32.
add_library(BastionAmsi SHARED src/amsi/amsi_provider.cpp src/amsi/BastionAmsi.def src/amsi/BastionAmsi.rc)
target_include_directories(BastionAmsi PRIVATE ${CMAKE_SOURCE_DIR}/src/common ${CMAKE_SOURCE_DIR}/assets)
target_link_libraries(BastionAmsi PRIVATE ole32)

# ---------------------------------------------------------------- command line
add_executable(bastionctl
  src/ctl/main.cpp
  src/ctl/driver_setup.cpp
  src/ctl/bastionctl.rc
  src/ctl/bastionctl.manifest)
target_link_libraries(bastionctl PRIVATE bastion_common fltlib)

# ---------------------------------------------------------------- management console
add_executable(BastionConsole WIN32
  src/console/main.cpp
  src/console/app.cpp
  src/console/gfx.cpp
  src/console/widgets.cpp
  src/console/pages_dashboard.cpp
  src/console/pages_threats.cpp
  src/console/pages_activity.cpp
  src/console/pages_scans.cpp
  src/console/pages_rules.cpp
  src/console/pages_settings.cpp
  src/console/BastionConsole.rc
  src/console/BastionConsole.manifest)
target_link_libraries(BastionConsole PRIVATE
  bastion_common d2d1 dwrite windowscodecs dwmapi uxtheme comctl32 comdlg32 shcore)

# Our .manifest files carry the UAC level; keep the linker from adding a conflicting one.
if(MSVC)
  target_link_options(BastionConsole PRIVATE /MANIFESTUAC:NO)
  target_link_options(bastionctl PRIVATE /MANIFESTUAC:NO)
endif()

# Resource scripts find bastion_version.h and the icon through the include path.
foreach(target BastionAgent bastionctl BastionConsole)
  target_include_directories(${target} PRIVATE ${CMAKE_SOURCE_DIR}/src/common ${CMAKE_SOURCE_DIR}/assets)
endforeach()

# ---------------------------------------------------------------- tests
enable_testing()
add_executable(sigma_tests tests/sigma_tests.cpp)
target_link_libraries(sigma_tests PRIVATE bastion_sigma)
add_test(NAME sigma COMMAND sigma_tests ${CMAKE_SOURCE_DIR}/rules/sigma ${CMAKE_SOURCE_DIR}/tests/sigma_samples.yml)

# ---------------------------------------------------------------- developer tools
option(BASTION_BUILD_TOOLS "Build developer tools (console mock agent)" ON)
if(BASTION_BUILD_TOOLS)
  # Serves synthetic data over the real control channel (see tools/mock_agent).
  add_executable(bastion_mock_agent tools/mock_agent/mock_agent.cpp src/agent/ipc_server.cpp src/agent/log.cpp)
  target_link_libraries(bastion_mock_agent PRIVATE bastion_common)
endif()

install(TARGETS BastionAgent bastionctl BastionConsole BastionAmsi RUNTIME DESTINATION bin)
