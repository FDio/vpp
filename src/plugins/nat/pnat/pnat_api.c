/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2021 Cisco and/or its affiliates.
 */

#include "pnat.h"
#include <vnet/vnet.h>
#include <pnat/pnat.api_enum.h>
#include <pnat/pnat.api_types.h>
#include <vlibmemory/api.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip_types_api.h>
#include <vnet/ip/reass/ip4_sv_reass.h>
#include <vnet/ip/reass/ip6_full_reass.h>
#include <vnet/ip/reass/ip6_sv_reass.h>
#include <vpp/app/version.h>

/*
 * This file contains the API handlers for the pnat.api
 */

#define REPLY_MSG_ID_BASE pm->msg_id_base
#include <vlibapi/api_helper_macros.h>

static void vl_api_pnat_binding_add_t_handler(vl_api_pnat_binding_add_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_binding_add_reply_t *rmp;
    u32 binding_index;

    // for backward compatibility
    if (mp->match.proto == 0)
        mp->match.mask |= PNAT_PROTO;

    int rv = pnat_binding_add(&mp->match, &mp->rewrite, &binding_index);
    REPLY_MACRO2_END(VL_API_PNAT_BINDING_ADD_REPLY,
                     ({ rmp->binding_index = binding_index; }));
}

static void
vl_api_pnat_binding_add_v2_t_handler(vl_api_pnat_binding_add_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_binding_add_reply_t *rmp;
    u32 binding_index;
    int rv = pnat_binding_add(&mp->match, &mp->rewrite, &binding_index);
    REPLY_MACRO2_END(VL_API_PNAT_BINDING_ADD_V2_REPLY,
                     ({ rmp->binding_index = binding_index; }));
}

static void
vl_api_pnat_binding_attach_t_handler(vl_api_pnat_binding_attach_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_binding_attach_reply_t *rmp;
    int rv;

    VALIDATE_SW_IF_INDEX_END(mp);

    rv =
        pnat_binding_attach(mp->sw_if_index, mp->attachment, mp->binding_index);

bad_sw_if_index:
    REPLY_MACRO_END(VL_API_PNAT_BINDING_ATTACH_REPLY);
}

static void
vl_api_pnat_binding_detach_t_handler(vl_api_pnat_binding_detach_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_binding_detach_reply_t *rmp;
    int rv;

    VALIDATE_SW_IF_INDEX_END(mp);

    rv =
        pnat_binding_detach(mp->sw_if_index, mp->attachment, mp->binding_index);

bad_sw_if_index:
    REPLY_MACRO_END(VL_API_PNAT_BINDING_DETACH_REPLY);
}

static void vl_api_pnat_binding_del_t_handler(vl_api_pnat_binding_del_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_binding_del_reply_t *rmp;
    int rv = pnat_binding_del(mp->binding_index);
    REPLY_MACRO_END(VL_API_PNAT_BINDING_DEL_REPLY);
}

static void vl_api_pnat_flow_lookup_t_handler(vl_api_pnat_flow_lookup_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_flow_lookup_reply_t *rmp;
    u32 binding_index;
    int rv = 0;
    binding_index =
        pnat_flow_lookup(mp->sw_if_index, mp->attachment, &mp->match);
    if (binding_index == ~0) {
        rv = -1;
    }
    REPLY_MACRO2_END(VL_API_PNAT_FLOW_LOOKUP_REPLY,
                     ({ rmp->binding_index = binding_index; }));
}

static void send_bindings_details(u32 index, vl_api_registration_t *rp,
                                  u32 context) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_bindings_details_t *rmp;
    pnat_translation_t *t = pool_elt_at_index(pm->translations, index);

    /* Make sure every field is initiated (or don't skip the clib_memset()) */

    REPLY_MACRO_DETAILS4_END(VL_API_PNAT_BINDINGS_DETAILS, rp, context, ({
                                 rmp->match = t->match;
                                 rmp->rewrite = t->rewrite;
                             }));
}

static void vl_api_pnat_bindings_get_t_handler(vl_api_pnat_bindings_get_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_bindings_get_reply_t *rmp;

    i32 rv = 0;

    if (pool_elts(pm->translations) == 0) {
        REPLY_MACRO_END(VL_API_PNAT_BINDINGS_GET_REPLY);
        return;
    }

    /*
     * "cursor" comes from the get call, and allows client to continue a dump
     */
    REPLY_AND_DETAILS_MACRO_END(
        VL_API_PNAT_BINDINGS_GET_REPLY, pm->translations,
        ({ send_bindings_details(cursor, rp, mp->context); }));
}

static void send_interfaces_details(u32 index, vl_api_registration_t *rp,
                                    u32 context) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_interfaces_details_t *rmp;
    pnat_interface_t *i = pool_elt_at_index(pm->interfaces, index);

    /* Make sure every field is initiated (or don't skip the clib_memset()) */

    REPLY_MACRO_DETAILS4_END(
        VL_API_PNAT_INTERFACES_DETAILS, rp, context, ({
            rmp->sw_if_index = i->sw_if_index;
            clib_memcpy(rmp->enabled, i->enabled, sizeof(rmp->enabled));
            clib_memcpy(rmp->lookup_mask, i->lookup_mask,
                        sizeof(rmp->lookup_mask));
        }));
}

static void
vl_api_pnat_interfaces_get_t_handler(vl_api_pnat_interfaces_get_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_interfaces_get_reply_t *rmp;

    i32 rv = 0;

    if (pool_elts(pm->interfaces) == 0) {
        REPLY_MACRO_END(VL_API_PNAT_INTERFACES_GET_REPLY);
        return;
    }

    /*
     * "cursor" comes from the get call, and allows client to continue a dump
     */
    REPLY_AND_DETAILS_MACRO_END(
        VL_API_PNAT_INTERFACES_GET_REPLY, pm->interfaces,
        ({ send_interfaces_details(cursor, rp, mp->context); }));
}

static void
vl_api_pnat_set_metrics_config_t_handler(vl_api_pnat_set_metrics_config_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_set_metrics_config_reply_t *rmp;
    int rv = pnat_set_metrics_config(mp->enable ? true : false);
    REPLY_MACRO_END(VL_API_PNAT_SET_METRICS_CONFIG_REPLY);
}

static void
vl_api_pnat_get_metrics_config_t_handler(vl_api_pnat_get_metrics_config_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_get_metrics_config_reply_t *rmp;
    int rv = 0;
    bool enable = __atomic_load_n(&pm->metrics_enabled, __ATOMIC_ACQUIRE) != 0;
    REPLY_MACRO2_END(VL_API_PNAT_GET_METRICS_CONFIG_REPLY,
                     ({ rmp->enable = enable; }));
}

static void send_bindings_v2_details(u32 index, vl_api_registration_t *rp,
                                     u32 context) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_bindings_v2_details_t *rmp;
    pnat_translation_t *t = pool_elt_at_index(pm->translations, index);

    REPLY_MACRO_DETAILS4_END(VL_API_PNAT_BINDINGS_V2_DETAILS, rp, context, ({
                                 rmp->binding_index = index;
                                 rmp->epoch = t->epoch;
                                 rmp->match = t->match;
                                 rmp->rewrite = t->rewrite;
                             }));
}

static void
vl_api_pnat_bindings_v2_get_t_handler(vl_api_pnat_bindings_v2_get_t *mp) {
    pnat_main_t *pm = &pnat_main;
    vl_api_pnat_bindings_v2_get_reply_t *rmp;
    i32 rv = 0;

    if (pool_elts(pm->translations) == 0) {
        REPLY_MACRO2_END(VL_API_PNAT_BINDINGS_V2_GET_REPLY,
                         ({ rmp->cursor = ~0; }));
        return;
    }

    REPLY_AND_DETAILS_MACRO_END(
        VL_API_PNAT_BINDINGS_V2_GET_REPLY, pm->translations,
        ({ send_bindings_v2_details(cursor, rp, mp->context); }));
}

/* API definitions */
#include <vnet/format_fns.h>
#include <pnat/pnat.api.c>

/* Set up the API message handling tables */
clib_error_t *pnat_plugin_api_hookup(vlib_main_t *vm) {
    pnat_main_t *pm = &pnat_main;

    pm->msg_id_base = setup_message_id_table();

    return 0;
}

/*
 * Register the plugin and hook up the API
 */
#include <vnet/plugin/plugin.h>
VLIB_PLUGIN_REGISTER() = {
    .version = VPP_BUILD_VER,
    .description = "Policy 1:1 NAT",
};

clib_error_t *pnat_init(vlib_main_t *vm) {
    pnat_main_t *pm = &pnat_main;
    memset(pm, 0, sizeof(*pm));
    pnat_metrics_setup_names(pm);

    return pnat_plugin_api_hookup(vm);
}

VLIB_INIT_FUNCTION(pnat_init);
