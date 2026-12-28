# Copyright (c) 2022 Cisco and/or its affiliates.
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

add_vpp_plugin(http
  SOURCES
  http1/chunked.c
  http1/http1.c
  http2/hpack.c
  http2/http2.c
  http2/frame.c
  http3/frame.c
  http3/qpack.c
  http3/http3.c
  http.c
  http_access_log.c
  http_buffer.c
  http_cli.c
  http_timer.c
)

add_vpp_plugin(http_unittest
  SOURCES
  test/http_test.c
)
