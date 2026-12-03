/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_uet_native_rtc_binding_h
#define included_uet_native_rtc_binding_h

#include <uet/svm_abi.h>
#include <uet_vpp_client.h>

enum
{
  UET_RTC_READY = 1u << 0,
};

typedef struct
{
  uint64_t generation;
  uint32_t queue_depth;
  uint32_t tx_capacity;
  uint32_t tx_headroom;
  uint32_t client_namespace;
  uint32_t owner_pid;
  uint32_t flags;
} uet_rtc_state_t;

/* Private ABI between the plugin and its packet client, on one VPP worker. */
typedef struct
{
  const char *name;
  uet_rtc_state_t *state;
  uet_vpp_svm_spsc_ring_t *tx;
  uet_vpp_svm_spsc_ring_t *tx_completion;
  void *context;
  void *(*tx_data) (void *context, uint32_t slot);
  void (*rx_release) (void *context, uint32_t token, uint64_t id);
  void *(*rx_frame) (void *context, const uet_vpp_client_rx_t *rx);
  int (*endpoint_control) (uint32_t client_namespace, const uet_vpp_svm_control_request_t *);
} uet_rtc_binding_t;

int uet_vpp_client_bind_rtc (const uet_rtc_binding_t *);
int uet_vpp_client_rtc_push_rx (const uet_vpp_client_rx_t *);
int uet_vpp_client_rtc_acquire_tx (uet_vpp_client_t *, uint32_t, size_t, uint32_t *, void **,
				   size_t *);
uint32_t uet_vpp_client_rtc_rx_pending (void);
int uet_rtc_create (const char *, uint32_t, uet_rtc_binding_t *);
int uet_rtc_delete (const char *);
void uet_native_rtc_rx_release (void *, uint32_t, uint64_t);
void *uet_native_rtc_rx_frame (void *, const uet_vpp_client_rx_t *);
void uet_vpp_client_rtc_rx_stats (uint64_t *, uint64_t *);
int uet_native_rtc_endpoint_control (uint32_t, const uet_vpp_svm_control_request_t *);

typedef struct
{
  int (*contains) (const void *payload, size_t length);
  int (*send) (const void *ip_header, size_t header_length, const void *payload, size_t length,
	       uint32_t crc, int retry);
} uet_rtc_tx_loan_ops_t;

int uet_vpp_client_rtc_bind_tx_loan (const uet_rtc_tx_loan_ops_t *);
int uet_vpp_client_rtc_has_tx_loan (const void *, size_t);
int uet_vpp_client_rtc_send_tx_loan (const void *, size_t, const void *, size_t, uint32_t, int);

#endif
