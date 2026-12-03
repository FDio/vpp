# SPDX-License-Identifier: Apache-2.0

set(VPP_UET_REF_ROOT "" CACHE PATH "Reference libuet source for the UET native RFC")

if(NOT VPP_UET_REF_ROOT)
  return()
endif()

if(NOT EXISTS "${VPP_UET_REF_ROOT}/uet_api_private.h" OR
   NOT EXISTS "${VPP_UET_REF_ROOT}/vpp-plugin/client/uet_vpp_client.h")
  message(FATAL_ERROR "VPP_UET_REF_ROOT must name a matching reference tree")
endif()

function(uet_add_context_plugin)
  add_vpp_plugin(uet-native-context
    SOURCES native_context.c
    LINK_LIBRARIES ${CMAKE_DL_LIBS}
    SUPPORTED_OS_LIST Linux
  )
  target_include_directories(uet_native_context_plugin SYSTEM PRIVATE
    ${VPP_UET_REF_ROOT}
    ${VPP_UET_REF_ROOT}/nic_shim
    ${VPP_UET_REF_ROOT}/util
    ${VPP_UET_REF_ROOT}/libfabric_headers
    ${VPP_UET_REF_ROOT}/libfabric_headers/include
  )
  target_compile_definitions(uet_native_context_plugin PRIVATE
    ENABLE_VERBS=0 UET_CONTEXT_RX_BORROW=1
  )
endfunction()

function(uet_add_ofi_plugin)
  add_vpp_plugin(uet-native-ofi-channel
    SOURCES native_ofi_channel.c
    LINK_LIBRARIES svm
    SUPPORTED_OS_LIST Linux
  )
  add_vpp_library(uet_native_packet_client
    SOURCES rtc_client.c
    COMPONENT vpp-plugin-core
  )
  set(uet_client_includes
    ${VPP_UET_REF_ROOT}/vpp-plugin
    ${VPP_UET_REF_ROOT}/vpp-plugin/client
  )
  target_include_directories(uet_native_packet_client_objs SYSTEM PRIVATE
    ${uet_client_includes}
  )
  target_include_directories(uet_native_ofi_channel_plugin SYSTEM PRIVATE
    ${uet_client_includes}
  )
  target_link_libraries(uet_native_ofi_channel_plugin uet_native_packet_client)
endfunction()

uet_add_context_plugin()
uet_add_ofi_plugin()
