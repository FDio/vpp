# Copyright (c) 2018 Cisco and/or its affiliates.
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

# Single plugin for both PPPoE roles: access concentrator (pppoe-input,
# pppoe-discovery-input, session encap/decap) and client (discovery FSM,
# PPP control plane in pppox/).  The two roles share pppoe.h (wire format,
# discovery codes and tags) and the unified 0x8863/0x8864 pppoe-input node.
add_vpp_plugin(pppoe
  SOURCES
  pppoe_api.c
  pppoe.c
  pppoe_cp.c
  pppoe_discovery_node.c
  pppoe_decap.c
  config.c
  pppoe_client.c
  pppoe_client_discovery.c
  pppoe_client_show.c
  pppoe_client_cli.c
  pppoe_client_node.c
  pppoe_client_api.c
  pppox/cli.c
  pppox/node.c
  pppox/ppp_auth.c
  pppox/ppp_fsm.c
  pppox/ppp_lcp.c
  pppox/ppp_md5.c
  pppox/ppp_ncp.c
  pppox/pppox.c

  MULTIARCH_SOURCES
  pppoe_discovery_node.c
  pppoe_decap.c
  pppoe_client_node.c
  pppox/node.c

  API_FILES
  pppoe.api
  pppoe_client.api
)
