# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Damjan Marion

# Temporary: generate headers which forward the includes of the old vlibmemory
# paths. No include guard, some of the headers are included twice.
function(add_vlibmemory_redirect_header file target)
  set(header ${VPP_BINARY_DIR}/vlibmemory/${file})
  file(CONFIGURE OUTPUT ${header} CONTENT "#include <${target}>\n")
  install(
    FILES ${header}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/vlibmemory
    COMPONENT vpp-dev
  )
endfunction()

# headers which have the same name at the new path
function(add_vlibmemory_redirect_headers path)
  foreach(file ${ARGN})
    add_vlibmemory_redirect_header(${file} ${path}/${file})
  endforeach()
endfunction()

add_vlibmemory_redirect_headers(vlib/api
  api.h
  vlib.api.h
  vlib.api_enum.h
  vlib.api_types.h
)

add_vlibmemory_redirect_header(memory_api.h vlib/api/api.h)
add_vlibmemory_redirect_header(socket_api.h vlib/api/api.h)

add_vlibmemory_redirect_headers(vlibapi
  memclnt.api.h
  memclnt.api_enum.h
  memclnt.api_types.h
  memory_client.h
  socket_client.h
  vl_memory_api_h.h
  vl_memory_msg_enum.h
)
