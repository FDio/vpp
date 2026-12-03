# SPDX-License-Identifier: Apache-2.0

set(VPP_UET_REF_ROOT "" CACHE PATH "Reference libuet source for the UET native RFC")

if(NOT VPP_UET_REF_ROOT)
  return()
endif()

if(NOT EXISTS "${VPP_UET_REF_ROOT}/uet_api_private.h")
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
    ENABLE_VERBS=0
  )
endfunction()

uet_add_context_plugin()

  add_vpp_plugin(uet-native-ofi-channel
  SOURCES native_ofi_channel.c
  LINK_LIBRARIES svm
  SUPPORTED_OS_LIST Linux
)
