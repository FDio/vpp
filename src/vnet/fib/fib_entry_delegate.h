/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2016 Cisco and/or its affiliates.
 */

#ifndef __FIB_ENTRY_DELEGATE_T__
#define __FIB_ENTRY_DELEGATE_T__

#include <vnet/fib/fib_node.h>
#include <vnet/fib/fib_entry.h>

/**
 * Delegate types
 */
typedef enum fib_entry_delegate_type_t_ {
    /**
     * Forwarding chain types:
     * for the vast majority of FIB entries only one chain is required - the
     * one that forwards traffic matching the fib_entry_t's fib_prefix_t. For those
     * fib_entry_t that are a resolution target for other fib_entry_t's they will also
     * need the chain to provide forwarding for those children. We store these additional
     * chains in delegates to save memory in the common case.
     */
    FIB_ENTRY_DELEGATE_CHAIN_UNICAST_IP4 = FIB_FORW_CHAIN_TYPE_UNICAST_IP4,
    FIB_ENTRY_DELEGATE_CHAIN_UNICAST_IP6 = FIB_FORW_CHAIN_TYPE_UNICAST_IP6,
    FIB_ENTRY_DELEGATE_CHAIN_MPLS_EOS = FIB_FORW_CHAIN_TYPE_MPLS_EOS,
    FIB_ENTRY_DELEGATE_CHAIN_MPLS_NON_EOS = FIB_FORW_CHAIN_TYPE_MPLS_NON_EOS,
    FIB_ENTRY_DELEGATE_CHAIN_ETHERNET = FIB_FORW_CHAIN_TYPE_ETHERNET,
    FIB_ENTRY_DELEGATE_CHAIN_NSH = FIB_FORW_CHAIN_TYPE_NSH,
    /**
     * Dependency list of covered entries.
     * these are more specific entries that are interested in changes
     * to their respective cover
     */
    FIB_ENTRY_DELEGATE_COVERED,
    /**
     * Tracker
     */
    FIB_ENTRY_DELEGATE_TRACK,
    /**
     * Attached import/export functionality
     */
    FIB_ENTRY_DELEGATE_ATTACHED_IMPORT,
    FIB_ENTRY_DELEGATE_ATTACHED_EXPORT,
} fib_entry_delegate_type_t;

#define FIB_ENTRY_DELEGATE_LAST (FIB_ENTRY_DELEGATE_ATTACHED_EXPORT)

#define FOR_EACH_DELEGATE_CHAIN(_entry, _fdt, _fed, _body)    \
{                                                             \
    for (_fdt = FIB_ENTRY_DELEGATE_CHAIN_UNICAST_IP4;         \
         _fdt <= FIB_ENTRY_DELEGATE_CHAIN_NSH;                \
         _fdt++)                                              \
    {                                                         \
        _fed = fib_entry_delegate_find(_entry, _fdt);         \
        if (NULL != _fed) {                                   \
            _body;                                            \
        }                                                     \
    }                                                         \
}

/**
 * State for FIB entry tracking
 */
typedef struct fib_entry_delegate_track_t_
{
    fib_node_t fedt_node;
    u32 fedt_sibling;
} fib_entry_delegate_track_t;

/**
 * A Delagate is a means to implmenet the Delagation design pattern; the extension of an
 * objects functionality through the composition of, and delgation to, other objects.
 * These 'other' objects are delegates. Delagates are thus attached to other FIB objects
 * to extend their functionality.
 */
typedef struct fib_entry_delegate_t_
{
    /**
     * The FIB entry object to which the delagate is attached
     */
    fib_node_index_t fd_entry_index;

    /**
     * The delagate type
     */
    fib_entry_delegate_type_t fd_type;

    /**
     * A union of data for the different delegate types
     * These delegates are stored in a sparse vector on the entry, so they
     * must all be of the same size. We could use indirection here for all types,
     * i.e. store an index, that's ok for large delegates, like the attached export
     * but for the chain delegates it's excessive
     */
    union
    {
        /**
         * Valid for the forwarding chain delegates. The LB that is built.
         */
        dpo_id_t fd_dpo;

        /**
         * Valid for the attached import cases. An index of the importer/exporter.
         * For the delegate types registered at run time, the index of the
         * provider's object.
         */
        fib_node_index_t fd_index;

        /**
         * For the cover tracking. The node list;
         */
        fib_node_list_t fd_list;

        /**
         * tracker state
         */
        fib_entry_delegate_track_t fd_track;
    };
} fib_entry_delegate_t;

struct fib_entry_t_;

/**
 * Format function for the delegate
 */
typedef u8 *(*fib_entry_delegate_format_t) (const fib_entry_delegate_t *fed,
                                            u8 *s);

/**
 * Return true if the entry can be used for forwarding as far as this
 * delegate is concerned. An entry is resolved when all its delegates agree.
 */
typedef int (*fib_entry_delegate_is_resolved_t) (
  const fib_entry_delegate_t *fed);

/**
 * A FIB entry delegate virtual function table
 */
typedef struct fib_entry_delegate_vft_t_
{
  fib_entry_delegate_format_t fedv_format;
  fib_entry_delegate_is_resolved_t fedv_is_resolved;
} fib_entry_delegate_vft_t;

/**
 * @brief Create a new delegate type and register its VFT.
 *
 * The provider owns the state of its delegates. It stores the index of its
 * object in fd_index and it must hold a lock on the entry for as long as the
 * delegate is attached.
 */
__clib_export extern fib_entry_delegate_type_t
fib_entry_delegate_register_new_type (const fib_entry_delegate_vft_t *vft);

/**
 * @brief Tell the children of an entry that the state of one of its
 * delegates has changed, so that they re-evaluate it.
 */
__clib_export extern void fib_entry_delegate_changed (fib_node_index_t fei);

__clib_export extern void
fib_entry_delegate_remove (fib_entry_t *fib_entry,
                           fib_entry_delegate_type_t type);

__clib_export extern fib_entry_delegate_t *
fib_entry_delegate_find_or_add (fib_entry_t *fib_entry,
                                fib_entry_delegate_type_t fdt);
__clib_export extern fib_entry_delegate_t *
fib_entry_delegate_find (const fib_entry_t *fib_entry,
                         fib_entry_delegate_type_t type);

extern int fib_entry_delegate_is_resolved (const fib_entry_t *fib_entry);

extern fib_forward_chain_type_t fib_entry_delegate_type_to_chain_type(
    fib_entry_delegate_type_t type);

extern fib_entry_delegate_type_t fib_entry_chain_type_to_delegate_type(
     fib_forward_chain_type_t type);

extern u8 *format_fib_entry_delegate(u8 * s, va_list * args) __clib_va_args ("index_t");

extern fib_node_index_t fib_entry_delegate_get_index (const fib_entry_delegate_t *fed);
extern fib_entry_delegate_t * fib_entry_delegate_get (fib_node_index_t fedi);

#endif
