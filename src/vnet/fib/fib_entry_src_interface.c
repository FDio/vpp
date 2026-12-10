/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#include "fib_entry.h"
#include "fib_entry_src.h"
#include "fib_path_list.h"
#include "fib_internal.h"
#include "fib_table.h"
#include "fib_entry_cover.h"
#include "fib_attached_export.h"

#include <vnet/ip/ip.h>

/**
 * Source initialisation Function 
 */
static void
fib_entry_src_interface_init (fib_entry_src_t *src)
{
    src->u.interface.fesi_cover = FIB_NODE_INDEX_INVALID;
    src->u.interface.fesi_sibling = FIB_NODE_INDEX_INVALID;
}

static void
fib_entry_src_interface_add (fib_entry_src_t *src,
                             const fib_entry_t *entry,
                             fib_entry_flag_t flags,
                             dpo_proto_t proto,
                             const dpo_id_t *dpo)
{
    src->fes_pl = fib_path_list_create_special(
                      proto,
                      fib_entry_src_flags_2_path_list_flags(flags),
                      dpo);
}

static void
fib_entry_src_interface_remove (fib_entry_src_t *src)
{
    src->fes_pl = FIB_NODE_INDEX_INVALID;
    ASSERT(src->u.interface.fesi_sibling == ~0);
}

/*
 * The glean adjacency of a connected prefix of an interface, or NULL
 */
static ip_adjacency_t *
fib_entry_src_interface_get_glean (fib_entry_t *cover)
{
    fib_entry_src_t *src;
    ip_adjacency_t *adj;
    adj_index_t ai;

    src = fib_entry_src_find (cover, FIB_SOURCE_INTERFACE);

    if (NULL == src)
    {
        /*
         * The cover is not an interface source, no work
         */
        return (NULL);
    }

    ai = fib_path_list_get_adj(src->fes_pl,
                               fib_entry_get_default_chain_type(cover));

    if (INDEX_INVALID == ai)
        return (NULL);

    adj = adj_get(ai);

    /*
     * the connected prefix will link to a glean on a non-p2p
     * interface.
     */
    if (IP_LOOKUP_NEXT_GLEAN != adj->lookup_next_index)
        return (NULL);

    return (adj);
}

/*
 * The position of a local prefix among the addresses of the interface
 * of a glean, in the order they were added; ~0 if it is not one of them.
 */
static u32
fib_entry_src_interface_address_position (const ip_adjacency_t *glean,
                                          const fib_prefix_t *local)
{
    ip_interface_address_t *ia;
    ip_lookup_main_t *lm;
    u32 pos = 0, found = ~0;

    switch (local->fp_proto)
    {
    case FIB_PROTOCOL_IP4:
        lm = &ip4_main.lookup_main;
        break;
    case FIB_PROTOCOL_IP6:
        lm = &ip6_main.lookup_main;
        break;
    default:
        return (~0);
    }

    foreach_ip_interface_address (lm, ia, glean->rewrite_header.sw_if_index, 1,
    ({
        if (~0 == found)
        {
            if (FIB_PROTOCOL_IP4 == local->fp_proto ?
                ip4_address_is_equal (ip_interface_address_get_address (lm, ia),
                                      &local->fp_addr.ip4) :
                ip6_address_is_equal (ip_interface_address_get_address (lm, ia),
                                      &local->fp_addr.ip6))
                found = pos;
        }
        pos++;
    }));

    return (found);
}

typedef struct fesi_select_glean_ctx_t_ {
    const ip_adjacency_t *glean;
    fib_node_index_t best;
    u32 best_pos;
    fib_node_index_t current;
    u32 current_pos;
} fesi_select_glean_ctx_t;

static walk_rc_t
fib_entry_src_interface_select_glean_walk (fib_entry_t *cover,
                                           fib_node_index_t covered,
                                           void *arg)
{
    fesi_select_glean_ctx_t *ctx = arg;
    fib_entry_t *covered_entry;
    fib_entry_src_t *covered_src;
    u32 pos;

    covered_entry = fib_entry_get (covered);
    covered_src = fib_entry_src_find (covered_entry, FIB_SOURCE_INTERFACE);

    if ((NULL == covered_src) ||
        !(covered_src->fes_entry_flags & FIB_ENTRY_FLAG_LOCAL))
        return (WALK_CONTINUE);

    /*
     * Ensure we are updating with a host in the connected's subnet
     */
    if (!fib_prefix_is_cover(&ctx->glean->sub_type.glean.rx_pfx,
                             &covered_entry->fe_prefix))
        return (WALK_CONTINUE);

    pos = fib_entry_src_interface_address_position (ctx->glean,
                                                    &covered_entry->fe_prefix);

    if (covered_src->fes_flags & FIB_ENTRY_SRC_FLAG_PROVIDES_GLEAN)
    {
        ctx->current = covered;
        ctx->current_pos = pos;
    }

    if (FIB_NODE_INDEX_INVALID == ctx->best || pos < ctx->best_pos)
    {
        ctx->best = covered;
        ctx->best_pos = pos;
    }

    return (WALK_CONTINUE);
}

/*
 * Make the source of the glean of a connected prefix the address of the
 * interface in the prefix that was added first, whatever the order in which
 * the FIB sees the connected prefix and its local prefixes: the order of the
 * interface addresses, not that of the FIB, as Linux keeps the first address
 * of a subnet as its primary. An address added later to the same subnet, such
 * as a VRRP virtual address, does not become the source of the ARP requests
 * and neighbor solicitations while the first one is there.
 */
static void
fib_entry_src_interface_select_glean (fib_entry_t *cover)
{
    fesi_select_glean_ctx_t ctx = {
        .best = FIB_NODE_INDEX_INVALID,
        .best_pos = ~0,
        .current = FIB_NODE_INDEX_INVALID,
        .current_pos = ~0,
    };
    fib_entry_t *best;
    ip_adjacency_t *adj;

    adj = fib_entry_src_interface_get_glean (cover);

    if (NULL == adj)
        return;

    ctx.glean = adj;
    fib_entry_cover_walk (cover, fib_entry_src_interface_select_glean_walk,
                          &ctx);

    /*
     * keep the current source unless an address precedes it
     */
    if (FIB_NODE_INDEX_INVALID == ctx.best ||
        (FIB_NODE_INDEX_INVALID != ctx.current &&
         ctx.current_pos <= ctx.best_pos))
        return;

    if (FIB_NODE_INDEX_INVALID != ctx.current)
        fib_entry_src_find (fib_entry_get (ctx.current),
                            FIB_SOURCE_INTERFACE)->fes_flags &=
            ~FIB_ENTRY_SRC_FLAG_PROVIDES_GLEAN;

    best = fib_entry_get (ctx.best);
    adj->sub_type.glean.rx_pfx.fp_addr = best->fe_prefix.fp_addr;
    fib_entry_src_find (best, FIB_SOURCE_INTERFACE)->fes_flags |=
        FIB_ENTRY_SRC_FLAG_PROVIDES_GLEAN;
}

static void
fib_entry_src_interface_path_swap (fib_entry_src_t *src,
				   const fib_entry_t *entry,
				   fib_path_list_flags_t pl_flags,
				   const fib_route_path_t *paths)
{
    src->fes_pl = fib_path_list_create(pl_flags, paths);
}

/*
 * Source activate. 
 * Called when the source is teh new longer best source on the entry
 */
static int
fib_entry_src_interface_activate (fib_entry_src_t *src,
				  const fib_entry_t *fib_entry)
{
    fib_entry_t *cover;

    if (FIB_ENTRY_FLAG_LOCAL & src->fes_entry_flags)
    {
	/*
	 * Track the covering attached/connected cover. This is so that
	 * during an attached export of the cover, this local prefix is
	 * also exported
	 */
	src->u.interface.fesi_cover =
	    fib_table_get_less_specific(fib_entry->fe_fib_index,
					&fib_entry->fe_prefix);

	ASSERT(FIB_NODE_INDEX_INVALID != src->u.interface.fesi_cover);

	cover = fib_entry_get(src->u.interface.fesi_cover);

	src->u.interface.fesi_sibling =
	    fib_entry_cover_track(cover, fib_entry_get_index(fib_entry));

	/*
	 * This local prefix may provide the glean of its cover
	 */
	fib_entry_src_interface_select_glean(cover);
    }
    else if (FIB_ENTRY_FLAG_CONNECTED & src->fes_entry_flags)
    {
	/*
	 * The local prefixes of the interface may already be covered by
	 * this prefix, when it was in the table from another source before
	 * the interface had an address in it (a route of a routing protocol
	 * to the same prefix): pick their glean now, as they will not be
	 * activated again.
	 */
	fib_entry_src_interface_select_glean(
	    fib_entry_get(fib_entry_get_index(fib_entry)));
    }

    return (!0);
}


/*
 * Source Deactivate. 
 * Called when the source is no longer best source on the entry
 */
static void
fib_entry_src_interface_deactivate (fib_entry_src_t *src,
				    const fib_entry_t *fib_entry)
{
    fib_entry_t *cover;

    /*
     * remove the dependency on the covering entry
     */
    if (FIB_NODE_INDEX_INVALID != src->u.interface.fesi_cover)
    {
	cover = fib_entry_get(src->u.interface.fesi_cover);
	fib_entry_cover_untrack(cover, src->u.interface.fesi_sibling);

	src->u.interface.fesi_cover = FIB_NODE_INDEX_INVALID;
	src->u.interface.fesi_sibling = ~0;

	/* If this was the glean address, find a new one */
	if (src->fes_flags & FIB_ENTRY_SRC_FLAG_PROVIDES_GLEAN)
	  {
	    src->fes_flags &= ~FIB_ENTRY_SRC_FLAG_PROVIDES_GLEAN;
	    fib_entry_src_interface_select_glean(cover);
	  }
    }
}

static fib_entry_src_cover_res_t
fib_entry_src_interface_cover_change (fib_entry_src_t *src,
				      const fib_entry_t *fib_entry)
{
    fib_entry_src_cover_res_t res = {
	.install = !0,
	.bw_reason = FIB_NODE_BW_REASON_FLAG_NONE,
    };

    if (FIB_NODE_INDEX_INVALID == src->u.interface.fesi_cover)
    {
	/*
	 * not tracking the cover. surprised we got poked?
	 */
	return (res);
    }

    /*
     * this function is called when this entry's cover has a more specific
     * entry inserted benaeth it. That does not necessarily mean that this
     * entry is covered by the new prefix. check that
     */
    if (src->u.interface.fesi_cover !=
        fib_table_get_less_specific(fib_entry->fe_fib_index,
                                    &fib_entry->fe_prefix))
    {
	fib_entry_src_interface_deactivate(src, fib_entry);
	fib_entry_src_interface_activate(src, fib_entry);
    }
    return (res);
}

static void
fib_entry_src_interface_installed (fib_entry_src_t *src,
				   const fib_entry_t *fib_entry)
{
    /*
     * The interface source now rules! poke our cover to get exported
     */
    fib_entry_t *cover;

    if (FIB_NODE_INDEX_INVALID != src->u.interface.fesi_cover)
    {
	cover = fib_entry_get(src->u.interface.fesi_cover);

	fib_attached_export_covered_added(cover,
					  fib_entry_get_index(fib_entry));
    }
}

static u8*
fib_entry_src_interface_format (fib_entry_src_t *src,
				u8* s)
{
    return (format(s, " cover:%d", src->u.interface.fesi_cover));
}

const static fib_entry_src_vft_t interface_src_vft = {
    .fesv_init = fib_entry_src_interface_init,
    .fesv_add = fib_entry_src_interface_add,
    .fesv_remove = fib_entry_src_interface_remove,
    .fesv_path_swap = fib_entry_src_interface_path_swap,
    .fesv_activate = fib_entry_src_interface_activate,
    .fesv_deactivate = fib_entry_src_interface_deactivate,
    .fesv_format = fib_entry_src_interface_format,
    .fesv_installed = fib_entry_src_interface_installed,
    .fesv_cover_change = fib_entry_src_interface_cover_change,
    /*
     * not concerned about updates to the cover. the cover will
     * decide to export or not
     */
};

void
fib_entry_src_interface_register (void)
{
    fib_entry_src_behaviour_register(FIB_SOURCE_BH_INTERFACE,
                                     &interface_src_vft);
}
