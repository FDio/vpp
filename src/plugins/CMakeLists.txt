# SPDX-License-Identifier: Apache-2.0
# Copyright(c) 2025 Cisco Systems, Inc.

# Add local include paths for plugins.
include_directories (
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_BINARY_DIR}
)

# Configure requested plugins list.
set(VPP_PLUGINS
  ""
  CACHE
  STRING "Comma-separated list of plugins included in build"
)

# Configure excluded plugins list.
set(VPP_EXCLUDED_PLUGINS
  ""
  CACHE
  STRING "Comma-separated list of core plugins excluded from packaging and tests"
)

# Keep test discovery aligned with the components that were actually built.
function(vpp_write_test_config all_plugins built_plugins)
  set(_excluded ${all_plugins})
  list(REMOVE_DUPLICATES _excluded)
  if(built_plugins)
    list(REMOVE_ITEM _excluded ${built_plugins})
  endif()
  string(REPLACE "-" "_" _excluded "${_excluded}")
  list(SORT _excluded)
  set(_excluded_json "")
  if(_excluded)
    list(JOIN _excluded "\", \"" _excluded_json)
    set(_excluded_json "\"${_excluded_json}\"")
  endif()
  if(VPP_BUILD_NON_FIPS_COMPONENTS)
    set(_non_fips true)
  else()
    set(_non_fips false)
  endif()
  file(WRITE "${CMAKE_BINARY_DIR}/vpp_test_config.json"
    "{\n  \"build_non_fips_components\": ${_non_fips},\n  \"excluded_plugins\": [${_excluded_json}]\n}\n")
endfunction()

# Parse plugin selection lists.
set(VPP_PLUGINS_FILTER "")
set(VPP_PLUGINS_EXCLUDE "")

# ninja enable-plugin-<name> and ninja disable-plugin-<name> change the list of plugins to build.
# <name> is the name the plugin registers with add_vpp_plugin (), which has dashes, the name of
# its directory works as well when it is different.
file(GLOB _vpp_plugin_cmake_files RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/*/CMakeLists.txt
)
foreach(f ${_vpp_plugin_cmake_files})
  get_filename_component(_vpp_plugin_dir ${f} DIRECTORY)
  file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/${f} _vpp_plugin_calls REGEX "add_vpp_plugin[ \t]*\\(")
  set(_vpp_plugin_names)
  foreach(_call ${_vpp_plugin_calls})
    string(REGEX MATCH "add_vpp_plugin[ \t]*\\([ \t]*([A-Za-z0-9_-]+)" _match "${_call}")
    if(CMAKE_MATCH_1)
      string(REPLACE "_" "-" _vpp_plugin_name ${CMAKE_MATCH_1})
      list(APPEND _vpp_plugin_names ${_vpp_plugin_name})
    endif()
  endforeach()
  if(NOT _vpp_plugin_names)
    string(REPLACE "_" "-" _vpp_plugin_names ${_vpp_plugin_dir})
  endif()
  list(APPEND _vpp_all_plugin_names ${_vpp_plugin_names})
  set(_vpp_dir_plugins_${_vpp_plugin_dir} ${_vpp_plugin_names})
  foreach(_name ${_vpp_plugin_names})
    vpp_add_select_targets(plugin ${_name} ${_name} "${VPP_PLUGINS}" "${VPP_EXCLUDED_PLUGINS}" "")
  endforeach()
  list(LENGTH _vpp_plugin_names _n_names)
  if(_n_names EQUAL 1)
    string(REPLACE "_" "-" _dir_d ${_vpp_plugin_dir})
    vpp_add_select_targets(plugin ${_dir_d} ${_vpp_plugin_names} "${VPP_PLUGINS}" "${VPP_EXCLUDED_PLUGINS}" "")
  endif()
endforeach()

# WireGuard requires BLAKE2s, Curve25519 and ChaCha20-Poly1305. Omit it
# before its dependency checks, while leaving configurable crypto users enabled.
set(_vpp_non_fips_plugin_dirs wireguard)
if(NOT VPP_BUILD_NON_FIPS_COMPONENTS)
  foreach(dir IN LISTS _vpp_non_fips_plugin_dirs)
    message(STATUS "Skipping ${dir}: VPP_BUILD_NON_FIPS_COMPONENTS=OFF")
    foreach(_name ${_vpp_dir_plugins_${dir}})
      string(REPLACE "-" "_" _name_c ${_name})
      # Reconfiguring ON -> OFF must not leave a loadable stale plugin.
      file(REMOVE "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}/vpp_plugins/${_name_c}_plugin.so")
      install(CODE
        "file(REMOVE \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${VPP_LIBRARY_DIR}/vpp_plugins/${_name_c}_plugin.so\")"
        COMPONENT vpp-plugin-core)
    endforeach()
  endforeach()
endif()

# Allow explicit disable without scanning subdirs.
if(VPP_PLUGINS STREQUAL "none")
  message(STATUS "VPP plugins explicitly disabled")
  vpp_write_test_config("${_vpp_all_plugin_names}" "")
  return()
endif()

if(DEFINED VPP_PLUGINS AND NOT VPP_PLUGINS STREQUAL "")
  string(REGEX REPLACE "[ \t]*,[ \t]*" ";" VPP_PLUGINS_FILTER "${VPP_PLUGINS}")
  list(FILTER VPP_PLUGINS_FILTER EXCLUDE REGEX "^$")
  string(REPLACE "_" "-" VPP_PLUGINS_FILTER "${VPP_PLUGINS_FILTER}")
endif()

if(DEFINED VPP_EXCLUDED_PLUGINS AND NOT VPP_EXCLUDED_PLUGINS STREQUAL "")
  string(REGEX REPLACE "[,]+" ";" VPP_PLUGINS_EXCLUDE "${VPP_EXCLUDED_PLUGINS}")
  list(FILTER VPP_PLUGINS_EXCLUDE EXCLUDE REGEX "^$")
  string(REPLACE "_" "-" VPP_PLUGINS_EXCLUDE "${VPP_PLUGINS_EXCLUDE}")
endif()

# Initialize built list and request sentinels for validation.
set_property(GLOBAL PROPERTY VPP_PLUGINS_LIST "")
set_property(GLOBAL PROPERTY VPP_PLUGINS_ALL_LIST "")
if(DEFINED VPP_PLUGINS AND NOT VPP_PLUGINS STREQUAL "" AND NOT VPP_PLUGINS STREQUAL "none")
  set(_vpp_plugins_filter ${VPP_PLUGINS_FILTER})
  list(APPEND _vpp_plugins_filter "__EOL__")
  set_property(GLOBAL PROPERTY VPP_PLUGINS_FILTER "${_vpp_plugins_filter}")
endif()
if(DEFINED VPP_EXCLUDED_PLUGINS AND NOT VPP_EXCLUDED_PLUGINS STREQUAL "")
  set(_vpp_plugins_exclude ${VPP_PLUGINS_EXCLUDE})
  list(APPEND _vpp_plugins_exclude "__EOL__")
  set_property(GLOBAL PROPERTY VPP_PLUGINS_EXCLUDE "${_vpp_plugins_exclude}")
endif()

# Discover and add all plugin subdirs.
# find and add all plugin subdirs
FILE(GLOB files RELATIVE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/*/CMakeLists.txt
)

foreach (f ${files})
  get_filename_component(dir ${f} DIRECTORY)
  if(NOT VPP_BUILD_NON_FIPS_COMPONENTS AND dir IN_LIST _vpp_non_fips_plugin_dirs)
    foreach(_property VPP_PLUGINS_FILTER VPP_PLUGINS_EXCLUDE)
      get_property(_pending GLOBAL PROPERTY ${_property})
      list(REMOVE_ITEM _pending ${_vpp_dir_plugins_${dir}})
      set_property(GLOBAL PROPERTY ${_property} "${_pending}")
    endforeach()
    continue()
  endif()
  add_subdirectory(${dir})
endforeach()

# Normalize the built plugins list for summary output.
get_property(VPP_PLUGINS_LIST GLOBAL PROPERTY VPP_PLUGINS_LIST)
list(REMOVE_DUPLICATES VPP_PLUGINS_LIST)
list(SORT VPP_PLUGINS_LIST)
set(VPP_PLUGINS_LIST ${VPP_PLUGINS_LIST} PARENT_SCOPE)
vpp_write_test_config("${_vpp_all_plugin_names}" "${VPP_PLUGINS_LIST}")

# Fail if any requested plugins were not found/registered.
get_property(_vpp_plugins_filter GLOBAL PROPERTY VPP_PLUGINS_FILTER)
vpp_check_consumed_list(_vpp_plugins_filter "VPP_PLUGINS requested but not found")

# Fail if excluded plugin names were not found/registered.
get_property(_vpp_plugins_exclude GLOBAL PROPERTY VPP_PLUGINS_EXCLUDE)
vpp_check_consumed_list(_vpp_plugins_exclude "VPP_EXCLUDED_PLUGINS refers to unknown plugin(s)")
