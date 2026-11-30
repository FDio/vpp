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

add_vpp_library (vlibapi
  SOURCES
  api_shared.c
  api_format.c
  memory_shared.c
  jsonformat.c
  api_desc.c
  api_desc_json.c
  api_desc_format.c
  api_desc_load.c
  api_desc_endian.c
  api_desc_text.c
  api_desc_core.c

  INSTALL_HEADERS
  api.h
  api_common.h
  api_helper_macros.h
  api_types.h
  vat_helper_macros.h
  memory_shared.h
  jsonformat.h
  api_desc.h
  memory_client.h
  socket_client.h
  vl_memory_api_h.h
  vl_memory_msg_enum.h

  API_FILES
  memclnt.api

  LINK_LIBRARIES
  vppinfra svm

  COMPILE_DEFINITIONS VLIB_INCLUDE_FORBIDDEN
)

add_vpp_library (vlibmemoryclient
  SOURCES
  memory_client.c
  socket_client.c

  LINK_LIBRARIES vppinfra svm vlibapi

  COMPILE_DEFINITIONS VLIB_INCLUDE_FORBIDDEN
)

