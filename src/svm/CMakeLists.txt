# Copyright (c) 2018-2019 Cisco and/or its affiliates.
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
# svm shared library
##############################################################################
add_vpp_library(svm
  SOURCES
  fifo_segment.c
  message_queue.c
  queue.c
  svm.c
  ssvm.c
  svm_fifo.c
  svm_fifo_async.c

  MULTIARCH_SOURCES
  svm_fifo.c

  INSTALL_HEADERS
  fifo_segment.h
  fifo_types.h
  message_queue.h
  queue.h
  ssvm.h
  svm_common.h
  svm_fifo.h
  svm.h

  LINK_LIBRARIES vppinfra rt pthread
)
