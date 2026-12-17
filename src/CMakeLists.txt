# Copyright (c) 2018-2026 Cisco and/or its affiliates.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

cmake_minimum_required(VERSION 3.19)

##############################################################################
# Auto cross-compile when VPP_PLATFORM targets a different arch than host.
# Must happen before project() - that is when CMake picks the toolchain.
##############################################################################
if(DEFINED VPP_PLATFORM AND NOT VPP_PLATFORM STREQUAL "default")
  set(_vpp_early_platform_file ${CMAKE_CURRENT_SOURCE_DIR}/cmake/platform/${VPP_PLATFORM}.cmake)
  if(EXISTS ${_vpp_early_platform_file})
    include(${_vpp_early_platform_file})
  endif()
  if(DEFINED VPP_PLATFORM_ARCH AND NOT DEFINED CMAKE_SYSTEM_PROCESSOR
      AND NOT CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL VPP_PLATFORM_ARCH)
    set(CMAKE_SYSTEM_NAME Linux)
    set(CMAKE_SYSTEM_PROCESSOR ${VPP_PLATFORM_ARCH})
    set(CMAKE_C_COMPILER clang)
    set(CMAKE_C_COMPILER_TARGET ${VPP_PLATFORM_ARCH}-linux-gnu)
    set(CMAKE_ASM_COMPILER_TARGET ${VPP_PLATFORM_ARCH}-linux-gnu)
    set(CMAKE_FIND_ROOT_PATH /usr/${VPP_PLATFORM_ARCH}-linux-gnu)
    set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
    set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
    set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
    set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
  endif()
endif()

if (DEFINED VPP_PLATFORM_C_COMPILER_NAMES)
  set(CMAKE_C_COMPILER_NAMES ${VPP_PLATFORM_C_COMPILER_NAME})
else()
  set(CMAKE_C_COMPILER_NAMES clang gcc cc)
endif()

project(vpp C)

if(NOT DEFINED CMAKE_PREFIX_PATH)
  set(CMAKE_PREFIX_PATH
    /opt/vpp/external/${CMAKE_SYSTEM_PROCESSOR}
    /opt/vpp/optional/${CMAKE_SYSTEM_PROCESSOR}
  )
endif()

# pkg-config isn't restricted by CMAKE_FIND_ROOT_PATH on its own, so without
# this a cross build can pick up the host's .pc files (wrong-arch libraries).
if(CMAKE_CROSSCOMPILING AND CMAKE_FIND_ROOT_PATH)
  list(GET CMAKE_FIND_ROOT_PATH 0 _vpp_sysroot)
  if(NOT DEFINED ENV{PKG_CONFIG_LIBDIR})
    set(ENV{PKG_CONFIG_LIBDIR}
      "${_vpp_sysroot}/usr/lib/pkgconfig:${_vpp_sysroot}/usr/lib/${CMAKE_SYSTEM_PROCESSOR}-linux-gnu/pkgconfig:${_vpp_sysroot}/usr/share/pkgconfig")
  endif()
  if(NOT DEFINED ENV{PKG_CONFIG_SYSROOT_DIR})
    set(ENV{PKG_CONFIG_SYSROOT_DIR} "${_vpp_sysroot}")
  endif()
  unset(_vpp_sysroot)
endif()

if(NOT DEFINED CMAKE_INSTALL_LIBDIR AND EXISTS "/etc/debian_version")
  set(CMAKE_INSTALL_LIBDIR "lib/${CMAKE_LIBRARY_ARCHITECTURE}")
endif()

include(CheckCCompilerFlag)
include(CheckCSourceCompiles)
include(CheckIPOSupported)
include(GNUInstallDirs)
include(cmake/misc.cmake)
include(cmake/cpu.cmake)
include(cmake/ccache.cmake)

##############################################################################
# VPP Version
##############################################################################
execute_process(
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  COMMAND scripts/version
  OUTPUT_VARIABLE VPP_VERSION
  RESULT_VARIABLE VPP_VERSION_RESULT
  OUTPUT_STRIP_TRAILING_WHITESPACE
)

if (NOT VPP_VERSION_RESULT EQUAL 0 OR NOT VPP_VERSION)
  message(FATAL_ERROR "No VPP version: fetch the v* git tags or write it to src/scripts/.version")
endif()

if (VPP_PLATFORM)
  set(VPP_VERSION ${VPP_VERSION}-${VPP_PLATFORM_NAME})
endif()

string(REPLACE "-" ";" VPP_LIB_VERSION ${VPP_VERSION})
list(GET VPP_LIB_VERSION 0 VPP_LIB_VERSION)

##############################################################################
# compiler specifics
##############################################################################

set(MIN_SUPPORTED_CLANG_C_COMPILER_VERSION 9.0.0)
set(MIN_SUPPORTED_GNU_C_COMPILER_VERSION 9.0.0)

if(CMAKE_C_COMPILER_ID STREQUAL "Clang")
  if (CMAKE_C_COMPILER_VERSION VERSION_LESS MIN_SUPPORTED_CLANG_C_COMPILER_VERSION)
    set(COMPILER_TOO_OLD TRUE)
  endif()
elseif(CMAKE_C_COMPILER_ID STREQUAL "GNU")
  if (CMAKE_C_COMPILER_VERSION VERSION_LESS MIN_SUPPORTED_GNU_C_COMPILER_VERSION)
    set(COMPILER_TOO_OLD TRUE)
  endif()
  add_compile_options(-Wno-psabi)
  set(GCC_STRING_OVERFLOW_WARNING_DISABLE_VERSION 10.0.0)
  if (CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL GCC_STRING_OVERFLOW_WARNING_DISABLE_VERSION)
    add_compile_options(-Wno-stringop-overflow)
  endif()
  set(GCC_STRING_OVERREAD_WARNING_DISABLE_VERSION 12.0.0)
  if (CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL GCC_STRING_OVERREAD_WARNING_DISABLE_VERSION)
    add_compile_options(-Wno-stringop-overread)
  endif()
  set(GCC_ARRAY_BOUNDS_WARNING_DISABLE_VERSION 12.0.0)
  if (CMAKE_C_COMPILER_VERSION VERSION_GREATER_EQUAL GCC_ARRAY_BOUNDS_WARNING_DISABLE_VERSION)
    add_compile_options(-Wno-array-bounds)
  endif()
else()
  message(WARNING "WARNING: Unsupported C compiler `${CMAKE_C_COMPILER_ID}` is used")
  set (PRINT_MIN_C_COMPILER_VER TRUE)
endif()
if (COMPILER_TOO_OLD)
  message(WARNING "WARNING: C compiler version is too old and it's usage may result")
  message(WARNING "         in sub-optimal binaries or lack of support for specific CPU types.")
  set (PRINT_MIN_C_COMPILER_VER TRUE)
endif()

if (PRINT_MIN_C_COMPILER_VER)
  string (APPEND _t "Supported C compilers are ")
  string (APPEND _t "Clang ${MIN_SUPPORTED_CLANG_C_COMPILER_VERSION} or higher ")
  string (APPEND _t "and GNU ${MIN_SUPPORTED_GNU_C_COMPILER_VERSION} or higher.")
  message(WARNING "         ${_t}")
  unset (_t)
endif()

##############################################################################
# cross compiling
##############################################################################

if(CMAKE_CROSSCOMPILING)
  if (${CMAKE_SYSTEM_NAME} MATCHES "Linux")
    set(COMPILER_SUFFIX "linux-gnu")
  elseif (${CMAKE_SYSTEM_NAME} MATCHES "FreeBSD")
    set(COMPILER_SUFFIX "freebsd")
  endif()

  set(CMAKE_IGNORE_PATH
    /usr/lib/${CMAKE_HOST_SYSTEM_PROCESSOR}-${COMPILER_SUFFIX}/
    /usr/lib/${CMAKE_HOST_SYSTEM_PROCESSOR}-${COMPILER_SUFFIX}/lib/
  )
  set(CMAKE_C_COMPILER_TARGET ${CMAKE_SYSTEM_PROCESSOR}-${COMPILER_SUFFIX})
endif()

##############################################################################
# build config
##############################################################################
check_c_compiler_flag("-Wno-address-of-packed-member"
		      compiler_flag_no_address_of_packed_member)
set(VPP_RUNTIME_DIR ${CMAKE_INSTALL_BINDIR} CACHE STRING "Relative runtime directory path")
set(VPP_LIBRARY_DIR ${CMAKE_INSTALL_LIBDIR} CACHE STRING "Relative library directory path")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/${VPP_RUNTIME_DIR})
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/${VPP_LIBRARY_DIR})
set(VPP_BINARY_DIR ${CMAKE_BINARY_DIR}/CMakeFiles)
set(PYENV PYTHONPYCACHEPREFIX=${CMAKE_BINARY_DIR}/CMakeFiles/__pycache__)

install(
  PROGRAMS scripts/vpp-check-libvnet-exports.sh
  DESTINATION ${VPP_RUNTIME_DIR}
  COMPONENT vpp-dev
)

if (CMAKE_BUILD_TYPE)
  add_compile_options(-g -Werror -Wall)
  # Embed source paths relative to the build dir instead of absolute ones, so
  # debug info still resolves when the build tree is reached through a
  # different mount path (e.g. an NFS automount prefix on a remote target).
  file(RELATIVE_PATH VPP_SOURCE_DIR_RELPATH ${CMAKE_BINARY_DIR} ${CMAKE_SOURCE_DIR})
  add_compile_options(-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=${VPP_SOURCE_DIR_RELPATH})
endif()

if (compiler_flag_no_address_of_packed_member)
  add_compile_options(-Wno-address-of-packed-member)
endif()

string(TOLOWER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE_LC)
string(TOUPPER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE_UC)

set(CMAKE_C_FLAGS_RELEASE "")
set(CMAKE_C_FLAGS_DEBUG "")

if (${CMAKE_BUILD_TYPE_LC} MATCHES "release")
  add_compile_options(-O3 -fstack-protector -fno-common)
  add_compile_definitions(_FORTIFY_SOURCE=2)
elseif (${CMAKE_BUILD_TYPE_LC} MATCHES "debug")
  add_compile_options(-O0 -fstack-protector -fno-common)
  add_compile_definitions(CLIB_DEBUG)
elseif (${CMAKE_BUILD_TYPE_LC} MATCHES "coverity")
  add_compile_options(-O0)
  add_compile_definitions(__COVERITY__)
elseif (${CMAKE_BUILD_TYPE_LC} MATCHES "gcov")
  add_compile_options(-O0 -fprofile-arcs -ftest-coverage -fprofile-update=prefer-atomic)
  add_compile_definitions(CLIB_DEBUG CLIB_GCOV)
  link_libraries(gcov)
endif()

set(BUILD_TYPES release debug coverity gcov)
string(REPLACE ";" " " BUILD_TYPES_STR "${BUILD_TYPES}")
set_property(CACHE CMAKE_BUILD_TYPE PROPERTY
	     HELPSTRING "Build type - valid options are: ${BUILD_TYPES_STR}")

##############################################################################
# link time optimizations
##############################################################################
if (CMAKE_BUILD_TYPE_UC STREQUAL "RELEASE")
  check_ipo_supported(RESULT _result)
  if (_result)
    option(VPP_USE_LTO "Link time optimization of release binaries" ON)
  endif()
endif()

if(VPP_USE_LTO)
  check_c_compiler_flag("-Wno-stringop-overflow"
		        compiler_flag_no_stringop_overflow)
endif()

##############################################################################
# packed relative relocations
##############################################################################
#
# The API descriptors have a relative relocation for each pointer, DT_RELR
# stores them in a form which is about fifty times smaller. The linker makes the
# binary need GLIBC_ABI_DT_RELR, so it can run only with glibc 2.36 or newer.

set(VPP_LINK_PACK_RELR)
execute_process(COMMAND getconf GNU_LIBC_VERSION
  OUTPUT_VARIABLE glibc_version OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
string(REGEX REPLACE "^glibc " "" glibc_version "${glibc_version}")
# ld from binutils older than 2.43 accepts the flag on aarch64 but ignores it
set(CMAKE_REQUIRED_LINK_OPTIONS "-Wl,-z,pack-relative-relocs")
check_c_source_compiles("int main (void) { return 0; }" linker_pack_relative_relocs_applied
  FAIL_REGEX "pack-relative-relocs ignored")
unset(CMAKE_REQUIRED_LINK_OPTIONS)
if(linker_pack_relative_relocs_applied AND glibc_version VERSION_GREATER_EQUAL 2.36)
  set(VPP_LINK_PACK_RELR "-Wl,-z,pack-relative-relocs")
endif()

##############################################################################
# libvnet symbol visibility
##############################################################################

option(VPP_LIBVNET_HIDDEN_VISIBILITY
  "Build libvnet with hidden visibility and explicit exports" ON)

option(VPP_BUILD_NON_FIPS_COMPONENTS
  "Build components and test scenarios requiring crypto unavailable in FIPS mode" ON)

##############################################################################
# sanitizers
##############################################################################

option(VPP_ENABLE_SANITIZE_ADDR "Enable Address Sanitizer" OFF)
set(VPP_SANITIZE_ADDR_OPTIONS
  "unmap_shadow_on_exit=1:disable_coredump=0:abort_on_error=1:detect_leaks=0"
  CACHE
  STRING "Address sanitizer arguments"
)

if (VPP_ENABLE_SANITIZE_ADDR)
  add_compile_options(-fsanitize=address)
  add_link_options(-fsanitize=address)
endif (VPP_ENABLE_SANITIZE_ADDR)

##############################################################################
# trajectory trace
##############################################################################

option(VPP_ENABLE_TRAJECTORY_TRACE "Build vpp with trajectory tracing enabled" OFF)
if(VPP_ENABLE_TRAJECTORY_TRACE)
  add_compile_definitions(VLIB_BUFFER_TRACE_TRAJECTORY=1)
endif()

##############################################################################
# unittest with clang code coverage
##############################################################################

if("${CMAKE_VERSION}" VERSION_GREATER_EQUAL "3.13" AND "${CMAKE_C_COMPILER_ID}" MATCHES "(Apple)?[Cc]lang")
  option(VPP_BUILD_TESTS_WITH_COVERAGE "Build unit tests with code coverage" OFF)
endif()

##############################################################################
# install config
##############################################################################
option(VPP_SET_RPATH "Set rpath for resulting binaries and libraries." ON)
if(VPP_SET_RPATH)
  set(CMAKE_INSTALL_RPATH "${CMAKE_INSTALL_PREFIX}/${VPP_LIBRARY_DIR}")
  # Keep the build-tree rpath $ORIGIN-relative rather than an absolute build
  # path, so binaries still find their libs when the build tree is reached
  # through a different mount path (e.g. an NFS automount prefix).
  set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)
endif()
set(CMAKE_INSTALL_MESSAGE NEVER)

include_directories (
	${CMAKE_SOURCE_DIR}
	${VPP_BINARY_DIR}
)
set(CMAKE_INSTALL_DEFAULT_COMPONENT_NAME "vpp")

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

include(cmake/syscall.cmake)
include(cmake/api.cmake)
include(cmake/library.cmake)
include(cmake/exec.cmake)
include(cmake/plugin.cmake)
include(cmake/crypto_engines.cmake)
include(cmake/drivers.cmake)
include(cmake/venv.cmake)
include(cmake/docs.cmake)

##############################################################################
# options
##############################################################################

set(VPP_TOOLS
  ""
  CACHE
  STRING "Comma-separated list of tools included in build"
)

# Parse tool selection list.
set(VPP_TOOLS_FILTER "")

if(DEFINED VPP_TOOLS AND NOT VPP_TOOLS STREQUAL "")
  if(NOT VPP_TOOLS STREQUAL "none")
    string(REGEX REPLACE "[ \t]*,[ \t]*" ";" VPP_TOOLS_FILTER "${VPP_TOOLS}")
    list(FILTER VPP_TOOLS_FILTER EXCLUDE REGEX "^$")
  endif()
endif()

# Initialize built list and request sentinel for validation.
set_property(GLOBAL PROPERTY VPP_TOOLS_LIST "")
if(DEFINED VPP_TOOLS AND NOT VPP_TOOLS STREQUAL "" AND NOT VPP_TOOLS STREQUAL "none")
  set(_vpp_tools_filter ${VPP_TOOLS_FILTER})
  list(APPEND _vpp_tools_filter "__EOL__")
  set_property(GLOBAL PROPERTY VPP_TOOLS_FILTER "${_vpp_tools_filter}")
endif()

set(VPP_TESTS
  ""
  CACHE
  STRING "Comma-separated list of tests included in build"
)

# Parse test selection list.
set(VPP_TESTS_FILTER "")

if(DEFINED VPP_TESTS AND NOT VPP_TESTS STREQUAL "")
  if(NOT VPP_TESTS STREQUAL "none")
    string(REGEX REPLACE "[ \t]*,[ \t]*" ";" VPP_TESTS_FILTER "${VPP_TESTS}")
    list(FILTER VPP_TESTS_FILTER EXCLUDE REGEX "^$")
  endif()
endif()

# Initialize built list and request sentinel for validation.
set_property(GLOBAL PROPERTY VPP_TESTS_LIST "")
if(DEFINED VPP_TESTS AND NOT VPP_TESTS STREQUAL "" AND NOT VPP_TESTS STREQUAL "none")
  set(_vpp_tests_filter ${VPP_TESTS_FILTER})
  list(APPEND _vpp_tests_filter "__EOL__")
  set_property(GLOBAL PROPERTY VPP_TESTS_FILTER "${_vpp_tests_filter}")
endif()

##############################################################################
# FreeBSD - use epoll-shim
##############################################################################
set(EPOLL_LIB "")
if("${CMAKE_SYSTEM_NAME}" STREQUAL "FreeBSD")
  find_path(EPOLL_SHIM_INCLUDE_DIR NAMES sys/epoll.h HINTS /usr/local/include/libepoll-shim)
  find_library(EPOLL_SHIM_LIB NAMES epoll-shim HINTS /usr/local/lib)

  if(EPOLL_SHIM_INCLUDE_DIR AND EPOLL_SHIM_LIB)
    message(STATUS "Found epoll-shim in ${EPOLL_SHIM_INCLUDE_DIR}")
    include_directories(${EPOLL_SHIM_INCLUDE_DIR})
    string(JOIN " " EPOLL_LIB "${EPOLL_SHIM_LIB}")
  endif()
endif()

##############################################################################
# subdirs - order matters
##############################################################################
option(VPP_HOST_TOOLS_ONLY "Build only host tools" OFF)
if(VPP_HOST_TOOLS_ONLY)
  set(SUBDIRS tools/vppapigen cmake)
  install(
    PROGRAMS
    vpp-api/vapi/vapi_c_gen.py
    vpp-api/vapi/vapi_cpp_gen.py
    vpp-api/vapi/vapi_json_parser.py
    DESTINATION ${VPP_RUNTIME_DIR}
    COMPONENT vpp-dev
  )
elseif(${CMAKE_SYSTEM_NAME} MATCHES "Linux|FreeBSD")
  find_package(OpenSSL)
  set(SUBDIRS
    clang-vpp-plugin vppinfra svm vlib vlibapi vnet vpp vat vat2 vcl vpp-api
    plugins drivers crypto_engines tools/vppapigen tools/g2 tools/perftool cmake
    pkg
    tools/appimage
  )
elseif("${CMAKE_SYSTEM_NAME}" STREQUAL "Darwin")
  set(SUBDIRS vppinfra)
else()
  message(FATAL_ERROR "Unsupported system: ${CMAKE_SYSTEM_NAME}")
endif()

foreach(DIR ${SUBDIRS})
  add_subdirectory(${DIR} ${VPP_BINARY_DIR}/${DIR})
endforeach()

get_property(_vpp_tools_list GLOBAL PROPERTY VPP_TOOLS_LIST)
list(REMOVE_DUPLICATES _vpp_tools_list)
list(SORT _vpp_tools_list)
set(VPP_TOOLS_LIST ${_vpp_tools_list})

get_property(_vpp_tests_list GLOBAL PROPERTY VPP_TESTS_LIST)
list(REMOVE_DUPLICATES _vpp_tests_list)
list(SORT _vpp_tests_list)
set(VPP_TESTS_LIST ${_vpp_tests_list})

# ninja enable-tool-<name>, disable-tool-<name>, enable-test-<name> and disable-test-<name>
foreach(_kind tool test)
  string(TOUPPER ${_kind} _KIND)
  get_property(_registered GLOBAL PROPERTY VPP_${_KIND}S_ALL_LIST)
  list(REMOVE_DUPLICATES _registered)
  string(REPLACE ";" "," _built "${VPP_${_KIND}S_LIST}")
  foreach(_name ${_registered})
    vpp_add_select_targets(${_kind} ${_name} ${_name} "${VPP_${_KIND}S}" "" "${_built}")
  endforeach()
endforeach()

##############################################################################
# detect if we are inside git repo and add configure dependency
##############################################################################
execute_process(
  WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
  COMMAND git rev-parse --show-toplevel
  OUTPUT_VARIABLE VPP_GIT_TOPLEVEL_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET
)

if (VPP_GIT_TOPLEVEL_DIR)
  set_property(
    DIRECTORY APPEND PROPERTY
    CMAKE_CONFIGURE_DEPENDS ${VPP_GIT_TOPLEVEL_DIR}/.git/index
  )
endif()

##############################################################################
# custom targets
##############################################################################

add_custom_target(run
  COMMAND ./${VPP_RUNTIME_DIR}/vpp -c config.yaml
  COMMENT "Starting VPP..."
  USES_TERMINAL
)

add_custom_target(debug
  COMMAND gdb --args ./${VPP_RUNTIME_DIR}/vpp -c config.yaml
  COMMENT "Starting VPP in the debugger..."
  USES_TERMINAL
)

add_custom_target(config
  COMMAND ccmake ${CMAKE_BINARY_DIR}
  COMMENT "Starting Configuration TUI..."
  USES_TERMINAL
)

if(TARGET vnet AND CMAKE_READELF)
  set(_vnet_export_check_dependencies vnet vpp)
  set(_vnet_export_check_consumers $<TARGET_FILE:vpp>)

  get_property(_vnet_export_check_plugins GLOBAL PROPERTY VPP_PLUGINS_LIST)
  foreach(name ${_vnet_export_check_plugins})
    string(REPLACE "-" "_" name "${name}")
    if(TARGET ${name}_plugin)
      list(APPEND _vnet_export_check_dependencies ${name}_plugin)
      list(APPEND _vnet_export_check_consumers $<TARGET_FILE:${name}_plugin>)
    endif()
  endforeach()

  get_property(_vnet_export_check_drivers GLOBAL PROPERTY VPP_DRIVERS_LIST)
  foreach(name ${_vnet_export_check_drivers})
    if(TARGET ${name}_driver)
      list(APPEND _vnet_export_check_dependencies ${name}_driver)
      list(APPEND _vnet_export_check_consumers $<TARGET_FILE:${name}_driver>)
    endif()
  endforeach()

  get_property(_vnet_export_check_engines GLOBAL PROPERTY VPP_CRYPTO_ENGINES_LIST)
  foreach(name ${_vnet_export_check_engines})
    if(TARGET ${name}_crypto_engine)
      list(APPEND _vnet_export_check_dependencies ${name}_crypto_engine)
      list(APPEND _vnet_export_check_consumers
        $<TARGET_FILE:${name}_crypto_engine>)
    endif()
  endforeach()

  set(_vnet_export_check_stamp
    ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/check-vnet-exports.stamp)

  add_custom_command(OUTPUT ${_vnet_export_check_stamp}
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_vnet_exports.sh
      ${CMAKE_READELF}
      $<TARGET_FILE:vnet>
      ${_vnet_export_check_consumers}
    COMMAND ${CMAKE_COMMAND} -E touch ${_vnet_export_check_stamp}
    DEPENDS
      ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check_vnet_exports.sh
      ${_vnet_export_check_dependencies}
    COMMENT "Checking libvnet exports used by in-tree consumers"
    COMMAND_EXPAND_LISTS
    VERBATIM
  )

  add_custom_target(check-vnet-exports ALL
    DEPENDS ${_vnet_export_check_stamp}
  )
endif()

foreach(bt ${BUILD_TYPES})
  add_custom_target(set-build-type-${bt}
    COMMAND cmake -DCMAKE_BUILD_TYPE:STRING=${bt} .
    COMMENT "Changing build type to ${bt}"
    USES_TERMINAL
  )
endforeach()

mark_as_advanced(CLEAR
  CMAKE_C_FLAGS
  CMAKE_C_COMPILER
  CMAKE_EXPORT_COMPILE_COMMANDS
  CMAKE_INSTALL_PREFIX
  CMAKE_LINKER
  CMAKE_SHARED_LINKER_FLAGS
  CMAKE_VERBOSE_MAKEFILE
)

##############################################################################
# print configuration
##############################################################################
message(STATUS "Configuration:")
pr("VPP platform" ${VPP_PLATFORM_NAME})
pr("VPP version" ${VPP_VERSION})
pr("VPP library version" ${VPP_LIB_VERSION})
pr("GIT toplevel dir" ${VPP_GIT_TOPLEVEL_DIR})
pr("Build type" ${CMAKE_BUILD_TYPE})
pr("C compiler" "${CMAKE_C_COMPILER} (${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION})")
pr("C flags" ${CMAKE_C_FLAGS}${CMAKE_C_FLAGS_${CMAKE_BUILD_TYPE_UC}})
pr("Linker flags (apps)" ${CMAKE_EXE_LINKER_FLAGS} ${CMAKE_EXE_LINKER_FLAGS_${CMAKE_BUILD_TYPE_UC}})
pr("Linker flags (libs)" ${CMAKE_SHARED_LINKER_FLAGS} ${CMAKE_SHARED_LINKER_FLAGS_${CMAKE_BUILD_TYPE_UC}})
include(cmake/test.cmake)

pr("Host processor" ${CMAKE_HOST_SYSTEM_PROCESSOR})
pr("Target processor" ${CMAKE_SYSTEM_PROCESSOR})
pr("Prefix path" ${CMAKE_PREFIX_PATH})
pr("Install prefix" ${CMAKE_INSTALL_PREFIX})
pr("Library dir" ${VPP_LIBRARY_DIR})
pr("Multiarch variants" ${MARCH_VARIANTS_NAMES})
pr("Plugins" ${VPP_PLUGINS_LIST})
pr("Drivers" ${VPP_DRIVERS_LIST})
pr("Crypto engines" ${VPP_CRYPTO_ENGINES_LIST})
pr("Non-FIPS components" ${VPP_BUILD_NON_FIPS_COMPONENTS})
pr("Tools" ${VPP_TOOLS_LIST})
pr("Tests" ${VPP_TESTS_LIST})
get_property(_vpp_clang_plugin GLOBAL PROPERTY VPP_CLANG_PLUGIN_ENABLED)
if(_vpp_clang_plugin)
  pr("Clang VPP Plugin" "enabled")
else()
  pr("Clang VPP Plugin" "disabled")
endif()

# Fail if any requested tools were not found/registered.
get_property(_vpp_tools_filter GLOBAL PROPERTY VPP_TOOLS_FILTER)
vpp_check_consumed_list(_vpp_tools_filter "VPP_TOOLS requested but not found")

# Fail if any requested tests were not found/registered.
get_property(_vpp_tests_filter GLOBAL PROPERTY VPP_TESTS_FILTER)
vpp_check_consumed_list(_vpp_tests_filter "VPP_TESTS requested but not found")
