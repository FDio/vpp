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

##############################################################################
# Generate vpp/app/version.h
##############################################################################
add_custom_command(
  OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/app/version.h
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  COMMAND mkdir
  ARGS -p ${CMAKE_CURRENT_BINARY_DIR}/app
  COMMAND scripts/generate_version_h
  ARGS ${CMAKE_CURRENT_BINARY_DIR}/app/version.h ${VPP_PLATFORM}
  COMMENT "Generating VPP version.h"
)

add_custom_target(vpp_version_h
  DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/app/version.h
)

install(
  FILES ${CMAKE_CURRENT_BINARY_DIR}/app/version.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/vpp/app
  COMPONENT vpp-dev
)

##############################################################################
# vpp binary
##############################################################################
configure_file(
  ${CMAKE_SOURCE_DIR}/vpp/vnet/config.h.in
  ${CMAKE_CURRENT_BINARY_DIR}/vnet/config.h
)

install(
  FILES ${CMAKE_CURRENT_BINARY_DIR}/vnet/config.h
  DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/vpp/vnet
  COMPONENT vpp-dev
)

set(VPP_API_FILES
  api/vpe_types.api
  api/vpe.api
)

vpp_add_api_files(vpp core vpp ${VPP_API_FILES})

foreach(file ${VPP_API_FILES})
  get_filename_component(dir ${file} DIRECTORY)
  install(
    FILES ${CMAKE_CURRENT_BINARY_DIR}/${file}.h
    ${CMAKE_CURRENT_BINARY_DIR}/${file}_enum.h
    ${CMAKE_CURRENT_BINARY_DIR}/${file}_types.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/vpp/${dir}
    COMPONENT vpp-dev
  )
endforeach()

set(VPP_API_DESC_SOURCES)
foreach(file ${VPP_API_FILES})
  list(APPEND VPP_API_DESC_SOURCES ${CMAKE_CURRENT_BINARY_DIR}/${file}_desc.c)
endforeach()

set(VPP_SOURCES
  ${VPP_API_DESC_SOURCES}
  vnet/main.c
  app/vpe_cli.c
  app/version.c
  api/api.c
  api/binary_api.c
  api/types.c
)

add_vpp_executable(vpp
  ENABLE_EXPORTS
  SOURCES ${VPP_SOURCES}
  LINK_LIBRARIES svm vlibapi vlib vppinfra vnet Threads::Threads ${CMAKE_DL_LIBS} ${EPOLL_LIB}
  DEPENDS vpp_version_h api_headers
)
# the API descriptors have a relative relocation for each pointer
target_link_options(vpp PRIVATE ${VPP_LINK_PACK_RELR})

##############################################################################
# vppctl binary
##############################################################################
add_vpp_tool(vppctl
  SOURCES app/vppctl.c
  LINK_LIBRARIES vppinfra ${EPOLL_LIB}
)

##############################################################################
# stats binaries
##############################################################################
add_vpp_tool(vpp_get_stats
  SOURCES app/vpp_get_stats.c
  LINK_LIBRARIES vppapiclient vppinfra
  DEPENDS api_headers
)

add_vpp_tool(vpp_prometheus_export
  SOURCES app/vpp_prometheus_export.c app/dump_metrics.c
  LINK_LIBRARIES vppapiclient vppinfra svm vlibapi ${EPOLL_LIB}
  DEPENDS api_headers
)

if(OPENSSL_FOUND)
  add_vpp_tool(vpp_prometheus_push
     SOURCES app/vpp_prometheus_push.c app/dump_metrics.c
     LINK_LIBRARIES vppapiclient vppinfra svm vlibapi ssl crypto ${EPOLL_LIB}
     DEPENDS api_headers
  )
else()
  message(WARNING "openssl headers not found - vpp_prometheus_push tool disabled")
endif()

add_vpp_test(test_dump_metrics
   SOURCES app/dump_metrics_test.c app/dump_metrics.c
   LINK_LIBRARIES vppapiclient vppinfra vlib svm vlibapi ${EPOLL_LIB}
   DEPENDS api_headers
)

option(VPP_BUILD_SESSION_STATS_EXPORT "Build the SFDP session statistics exporter" OFF)

if(VPP_BUILD_SESSION_STATS_EXPORT)
  add_vpp_executable(vpp_session_stats_export
    SOURCES
      app/session_stats_export/main.c
      app/session_stats_export/schema.c
      app/session_stats_export/ring.c
      app/session_stats_export/metrics.c
    LINK_LIBRARIES vppapiclient vppinfra svm vlibapi ${EPOLL_LIB}
    DEPENDS api_headers
  )
endif()

install(FILES conf/startup.conf DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/vpp COMPONENT vpp)
install(FILES conf/80-vpp.conf DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/sysctl.d COMPONENT vpp)


##############################################################################
# minimal interactive config.yaml  - only if not present
##############################################################################
if(NOT EXISTS ${CMAKE_BINARY_DIR}/config.yaml)
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/conf/config.yaml
    ${CMAKE_BINARY_DIR}/config.yaml
    COPYONLY
  )
endif()
