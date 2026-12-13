# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

##############################################################################
# clang plugin with VPP specific compile time checks
#
# It is built first and loaded into every C compilation, so this directory
# must be added before all directories with C code. A cross build runs the
# same clang with another target, so the plugin is built for the build host.
# It is enabled by default, disable it with -DVPP_CLANG_PLUGIN=OFF.
##############################################################################
option(VPP_CLANG_PLUGIN "Run VPP specific checks when compiling with clang" ON)

if(NOT VPP_CLANG_PLUGIN OR NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
  return()
endif()

if(CMAKE_C_COMPILER_VERSION VERSION_LESS 14)
  message(STATUS "VPP clang checks disabled: needs clang 14 or newer")
  return()
endif()

# plugin must be built against the headers of the clang which loads it
execute_process(
  COMMAND ${CMAKE_C_COMPILER} -print-resource-dir
  OUTPUT_VARIABLE resource_dir
  OUTPUT_STRIP_TRAILING_WHITESPACE
)
get_filename_component(llvm_dir ${resource_dir}/../../.. ABSOLUTE)

find_path(VPP_CLANG_INCLUDE_DIR clang/Frontend/FrontendPluginRegistry.h
  HINTS ${llvm_dir}/include NO_DEFAULT_PATH)
find_path(VPP_LLVM_INCLUDE_DIR llvm/ADT/StringRef.h
  HINTS ${llvm_dir}/include NO_DEFAULT_PATH)
mark_as_advanced(VPP_CLANG_INCLUDE_DIR VPP_LLVM_INCLUDE_DIR)

include(CheckLanguage)
check_language(CXX)

if(NOT VPP_CLANG_INCLUDE_DIR OR NOT VPP_LLVM_INCLUDE_DIR OR NOT CMAKE_CXX_COMPILER)
  message(STATUS "VPP clang checks disabled: needs C++ compiler, clang and llvm headers")
  return()
endif()

enable_language(CXX)

# The host compiler loads this plugin, so keep VPP's ASan flags out of it.
set_directory_properties(PROPERTIES
  COMPILE_OPTIONS ""
  COMPILE_DEFINITIONS ""
  LINK_OPTIONS ""
)

set(sources
  main.cpp common.cpp format.cpp unformat.cpp va_args.cpp
  vec.cpp hash.cpp foreach.cpp pool.cpp stale.cpp error.cpp c_string.cpp
  leak.cpp union_init.cpp
)

add_library(vpp_clang_plugin MODULE ${sources})
target_include_directories(vpp_clang_plugin SYSTEM PRIVATE
  ${VPP_CLANG_INCLUDE_DIR} ${VPP_LLVM_INCLUDE_DIR})
target_compile_definitions(vpp_clang_plugin PRIVATE
  _GNU_SOURCE __STDC_CONSTANT_MACROS __STDC_FORMAT_MACROS __STDC_LIMIT_MACROS)
# gcc reports false positive nonnull warnings inside clang headers
target_compile_options(vpp_clang_plugin PRIVATE -O2 -fno-rtti -Wall -Wno-nonnull)
set_target_properties(vpp_clang_plugin PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED ON
  PREFIX ""
  OUTPUT_NAME clang_vpp
  LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)

# the hash is a part of each compile command, so that changing the plugin
# compiles everything again
foreach(file ${sources} checks.h common.h va_args.h)
  file(SHA1 ${CMAKE_CURRENT_SOURCE_DIR}/${file} file_hash)
  string(SHA1 plugin_hash "${plugin_hash}${file_hash}")
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${file})
endforeach()

set(plugin ${CMAKE_CURRENT_BINARY_DIR}/clang_vpp${CMAKE_SHARED_MODULE_SUFFIX})
set_property(GLOBAL PROPERTY VPP_CLANG_PLUGIN_ENABLED ON)
set_property(DIRECTORY ${CMAKE_SOURCE_DIR} APPEND PROPERTY COMPILE_OPTIONS
  "$<$<COMPILE_LANGUAGE:C>:-fplugin=${plugin}>"
  "$<$<COMPILE_LANGUAGE:C>:-DVPP_CLANG_PLUGIN_HASH=${plugin_hash}>"
  # ccache leaves -D out of its hash when it looks at the preprocessed source
  "$<$<COMPILE_LANGUAGE:C>:-fplugin-arg-clang_vpp-hash=${plugin_hash}>"
)

# No C source can be compiled before the plugin is built. Compile steps wait
# for custom command outputs of the dependencies, but not for their libraries.
add_custom_command(
  OUTPUT plugin.stamp
  COMMAND ${CMAKE_COMMAND} -E touch plugin.stamp
  DEPENDS vpp_clang_plugin
  VERBATIM
)
add_custom_target(vpp_clang_plugin_ready DEPENDS plugin.stamp)

function(vpp_depend_on_clang_plugin dir)
  get_property(targets DIRECTORY ${dir} PROPERTY BUILDSYSTEM_TARGETS)
  foreach(target ${targets})
    get_target_property(type ${target} TYPE)
    if(type MATCHES "LIBRARY|EXECUTABLE" AND NOT type STREQUAL "INTERFACE_LIBRARY"
       AND NOT target STREQUAL "vpp_clang_plugin")
      add_dependencies(${target} vpp_clang_plugin_ready)
    endif()
  endforeach()

  get_property(subdirs DIRECTORY ${dir} PROPERTY SUBDIRECTORIES)
  foreach(subdir ${subdirs})
    vpp_depend_on_clang_plugin(${subdir})
  endforeach()
endfunction()

# runs when all targets are defined
cmake_language(DEFER DIRECTORY ${CMAKE_SOURCE_DIR}
  CALL vpp_depend_on_clang_plugin ${CMAKE_SOURCE_DIR})
