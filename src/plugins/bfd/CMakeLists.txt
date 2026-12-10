# Copyright (c) 2016 Cisco and/or its affiliates.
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

add_vpp_plugin(bfd
  SOURCES
  bfd_adj.c
  bfd_api.c
  bfd_cli.c
  bfd_fib.c
  bfd_main.c
  bfd_protocol.c
  bfd_udp.c
  export.c
  yaml_config.c

  API_FILES
  bfd.api

  INSTALL_HEADERS
  bfd_api.h
  bfd_main.h
  bfd_protocol.h
  bfd_udp.h
  export.h
)
