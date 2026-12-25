/* SPDX-License-Identifier: Apache-2.0 OR MIT
 * Copyright (c) 2015 Cisco and/or its affiliates.
 * Copyright (c) 2001, 2002, 2003 Eliot Dresselhaus
 */

#ifndef included_clib_h
#define included_clib_h

#include <stddef.h>
#include <stdalign.h>

#if __has_include(<vppinfra/config.h>)
#include <vppinfra/config.h>
#endif

#ifdef  __x86_64__
#include <x86intrin.h>
#endif

/* Standalone means to not assume we are running on a Unix box. */
#if ! defined (CLIB_STANDALONE) && ! defined (CLIB_LINUX_KERNEL)
#define CLIB_UNIX
#endif

#ifdef __linux__
#define CLIB_LINUX 1
#else
#define CLIB_LINUX 0
#endif

#include <vppinfra/types.h>
#include <vppinfra/atomics.h>

/* Global DEBUG flag.  Setting this to 1 or 0 turns off
   ASSERT (see vppinfra/error.h) & other debugging code. */
#ifndef CLIB_DEBUG
#define CLIB_DEBUG 0
#endif

#ifndef NULL
#define NULL ((void *) 0)
#endif

#define BITS(x)		(8*sizeof(x))
#define ARRAY_LEN(x)	(sizeof (x)/sizeof (x[0]))
#define FOREACH_ARRAY_ELT(a, b)                                               \
  for (typeof ((b)[0]) *(a) = (b); (a) - (b) < ARRAY_LEN (b); (a)++)

#define _STRUCT_FIELD(t,f) (((t *) 0)->f)
#define STRUCT_OFFSET_OF(t,f) offsetof(t, f)
#define STRUCT_BIT_OFFSET_OF(t,f) (BITS(u8) * STRUCT_OFFSET_OF (t, f))
#define STRUCT_SIZE_OF(t,f)   (sizeof (_STRUCT_FIELD (t, f)))
#define STRUCT_BITS_OF(t,f)   (BITS (_STRUCT_FIELD (t, f)))
#define STRUCT_ARRAY_LEN(t,f) ARRAY_LEN (_STRUCT_FIELD (t, f))
#define STRUCT_MARK(mark)     u8 mark[0]
#define STRUCT_MARK_PTR(v, f) &(v)->f

/* Stride in bytes between struct array elements. */
#define STRUCT_STRIDE_OF(t,f)			\
  (  ((uword) & (((t *) 0)[1].f))		\
   - ((uword) & (((t *) 0)[0].f)))

#define STRUCT_OFFSET_OF_VAR(v,f) ((uword) (&(v)->f) - (uword) (v))

/* Used to pack structure elements. */
#define CLIB_PACKED(x)	x __attribute__ ((packed))
#define CLIB_UNUSED(x)	x __attribute__ ((unused))

/* similar to CLIB_CACHE_LINE_ALIGN_MARK() but with arbitrary alignment */
#define CLIB_ALIGN_MARK(name, alignment) u8 name[0] __attribute__((aligned(alignment)))

/* Make a string from the macro's argument */
#define CLIB_STRING_MACRO(x) #x
/* the expansion of macro x as a string, e.g. CLIB_STRINGIFY (FOO_SIZE) */
#define CLIB_STRINGIFY(x) CLIB_STRING_MACRO (x)

#define CLIB_STRING_ARRAY(...)                                                \
  (char *[]) { __VA_ARGS__, 0 }

/* CLIB_FOR_EACH (m, a, x1, x2, ...) expands to m (a, x1) m (a, x2) ...,
 * for up to 342 items. The preprocessor does not expand a macro inside
 * its own expansion, so each item defers the next step to one more scan
 * and CLIB_PP_EXPAND scans the result enough times. */
#define CLIB_PP_EXPAND(...)                                                                        \
  CLIB_PP_EXPAND4 (CLIB_PP_EXPAND4 (CLIB_PP_EXPAND4 (CLIB_PP_EXPAND4 (__VA_ARGS__))))
#define CLIB_PP_EXPAND4(...)                                                                       \
  CLIB_PP_EXPAND3 (CLIB_PP_EXPAND3 (CLIB_PP_EXPAND3 (CLIB_PP_EXPAND3 (__VA_ARGS__))))
#define CLIB_PP_EXPAND3(...)                                                                       \
  CLIB_PP_EXPAND2 (CLIB_PP_EXPAND2 (CLIB_PP_EXPAND2 (CLIB_PP_EXPAND2 (__VA_ARGS__))))
#define CLIB_PP_EXPAND2(...)                                                                       \
  CLIB_PP_EXPAND1 (CLIB_PP_EXPAND1 (CLIB_PP_EXPAND1 (CLIB_PP_EXPAND1 (__VA_ARGS__))))
#define CLIB_PP_EXPAND1(...) __VA_ARGS__
#define CLIB_PP_PARENS	     ()
/* the contents of a parenthesized list, CLIB_PP_UNPAREN x for x = (a, b) */
#define CLIB_PP_UNPAREN(...) __VA_ARGS__

#define CLIB_FOR_EACH(m, a, ...) __VA_OPT__ (CLIB_PP_EXPAND (CLIB_FOR_EACH_ (m, a, __VA_ARGS__)))
#define CLIB_FOR_EACH_(m, a, x, ...)                                                               \
  m (a, x) __VA_OPT__ (CLIB_FOR_EACH_NEXT CLIB_PP_PARENS (m, a, __VA_ARGS__))
#define CLIB_FOR_EACH_NEXT() CLIB_FOR_EACH_

/* CLIB_FOR_EACH_LIST (m, a, foreach_foo) does the same for the items of
 * #define foreach_foo(_) _ (x1, y1) _ (x2, y2) ..., m (a, (x1, y1)) ... */
#define CLIB_FOR_EACH_LIST(m, a, list) CLIB_FOR_EACH_LIST_ (m, a list (CLIB_FOR_EACH_LIST_ITEM))
#define CLIB_FOR_EACH_LIST_(...)       CLIB_FOR_EACH (__VA_ARGS__)
#define CLIB_FOR_EACH_LIST_ITEM(...)   , (__VA_ARGS__)

#define CLIB_SWAP(a, b)                                                       \
  {                                                                           \
    typeof (a) __tmp = a;                                                     \
    a = b;                                                                    \
    b = __tmp;                                                                \
  }

/* sanitizers */
#ifdef __has_feature
#if __has_feature(address_sanitizer)
#define CLIB_SANITIZE_ADDR 1
#endif
#elif defined(__SANITIZE_ADDRESS__)
#define CLIB_SANITIZE_ADDR 1
#endif

#define __clib_unused __attribute__ ((unused))

/* Annotations for the clang VPP plugin, see clang_vpp_plugin.rst. They only
   exist while the plugin is loaded, and tell the checks what a function does
   with the memory it is given or returns, also when its body isn't visible in
   the translation unit. */
#ifdef VPP_CLANG_PLUGIN_HASH
/* the caller has to free what the function returns */
#define __clib_returns_owned __attribute__ ((annotate ("clang-vpp:returns_owned")))
/* the function neither frees nor keeps what is passed to it */
#define __clib_borrows __attribute__ ((annotate ("clang-vpp:borrows")))
/* the function takes a format string, as format () does, as argument number
   n counted from 1: __clib_format_fn (2) for format (u8 *s, char *fmt, ...) */
#define __clib_format_fn(n) __attribute__ ((annotate ("clang-vpp:format_fn", n)))
/* the same for a string which unformat () reads, the arguments which follow
   it are pointers */
#define __clib_unformat_fn(n) __attribute__ ((annotate ("clang-vpp:unformat_fn", n)))
/* the types which a format or unformat function reads with va_arg (), for
   callers in other files, e.g. __clib_va_args ("u32, void *") */
#define __clib_va_args(types) __attribute__ ((annotate ("clang-vpp:va_args", types)))
/* what a vector, pool, hash or bitmap function does with its first argument,
   which is a vector: uses it in place, neither freeing nor keeping it, may add
   elements and move it, may remove elements, may give elements another index,
   frees it, or returns it, possibly moved, and a new one if it is null */
#define __clib_vec_uses	   __attribute__ ((annotate ("clang-vpp:vec_uses")))
#define __clib_vec_grows   __attribute__ ((annotate ("clang-vpp:vec_grows")))
#define __clib_vec_shrinks __attribute__ ((annotate ("clang-vpp:vec_shrinks")))
#define __clib_vec_moves   __attribute__ ((annotate ("clang-vpp:vec_moves")))
#define __clib_vec_frees   __attribute__ ((annotate ("clang-vpp:vec_frees")))
#define __clib_vec_resized __attribute__ ((annotate ("clang-vpp:vec_resized")))
/* the second argument is a vector too, with elements of the same size */
#define __clib_vec_pair __attribute__ ((annotate ("clang-vpp:vec_pair")))
/* the same for functions which are only used on pools */
#define __clib_pool_uses  __attribute__ ((annotate ("clang-vpp:pool_uses")))
#define __clib_pool_grows __attribute__ ((annotate ("clang-vpp:pool_grows")))
#define __clib_pool_frees __attribute__ ((annotate ("clang-vpp:pool_frees")))
#else
#define __clib_returns_owned
#define __clib_borrows
#define __clib_format_fn(n)
#define __clib_unformat_fn(n)
#define __clib_va_args(types)
#define __clib_vec_uses
#define __clib_vec_grows
#define __clib_vec_shrinks
#define __clib_vec_moves
#define __clib_vec_frees
#define __clib_vec_resized
#define __clib_vec_pair
#define __clib_pool_uses
#define __clib_pool_grows
#define __clib_pool_frees
#endif
#define __clib_weak __attribute__ ((weak))
#define __clib_packed __attribute__ ((packed))
#define __clib_flatten	   __attribute__ ((flatten))
#define __clib_constructor __attribute__ ((constructor))
#define __clib_noinline __attribute__ ((noinline))
#ifdef __clang__
#define __clib_noclone
#else
#define __clib_noclone		  __attribute__ ((noclone))
#endif
#define __clib_aligned(x) __attribute__ ((aligned(x)))
#define __clib_section(s) __attribute__ ((section(s)))
#define __clib_tls_initial_exec	  __attribute__ ((tls_model ("initial-exec")))
#define __clib_warn_unused_result __attribute__ ((warn_unused_result))
#define __clib_export __attribute__ ((visibility("default")))
#ifdef __clang__
#define __clib_no_tail_calls __attribute__ ((disable_tail_calls))
#else
#define __clib_no_tail_calls                                                  \
  __attribute__ ((optimize ("no-optimize-sibling-calls")))
#endif

#ifdef CLIB_SANITIZE_ADDR
#define __clib_nosanitize_addr __attribute__ ((no_sanitize_address))
#else
#define __clib_nosanitize_addr
#endif

#define never_inline __attribute__ ((__noinline__))

#if CLIB_DEBUG > 0
#define always_inline static inline
#define static_always_inline static inline
#else
#define always_inline static inline __attribute__ ((__always_inline__))
#define static_always_inline static inline __attribute__ ((__always_inline__))
#endif


/* Reserved (unused) structure element with address offset between
   from and to. */
#define CLIB_PAD_FROM_TO(from,to) u8 pad_##from[(to) - (from)]

/* Hints to compiler about hot/cold code. */
#define PREDICT_FALSE(x) __builtin_expect((x),0)
#define PREDICT_TRUE(x) __builtin_expect((x),1)
#define COMPILE_TIME_CONST(x) __builtin_constant_p (x)
#define CLIB_ASSUME(x)                                                        \
  do                                                                          \
    {                                                                         \
      if (!(x))                                                               \
	__builtin_unreachable ();                                             \
    }                                                                         \
  while (0)

/*
 * Compiler barrier
 *   prevent compiler to reorder memory access across this boundary
 *   prevent compiler to cache values in register (force reload)
 * Not to be confused with CPU memory barrier below
 */
#define CLIB_COMPILER_BARRIER() asm volatile ("":::"memory")

/* Full memory barrier (read and write). */
#define CLIB_MEMORY_BARRIER() __sync_synchronize ()

#if __SSE__
#define CLIB_MEMORY_STORE_BARRIER() __builtin_ia32_sfence ()
#else
#define CLIB_MEMORY_STORE_BARRIER() __sync_synchronize ()
#endif

/*
 * DMA barriers order accesses to coherent, cacheable memory shared with a
 * DMA device.  They do not perform cache maintenance, change cacheability or
 * make non-coherent DMA memory visible to either the CPU or the device.
 */

/* Order DMA device writes before subsequent CPU reads. */
#if defined(__aarch64__)
#define CLIB_DMA_RMB() asm volatile ("dmb oshld" ::: "memory")
#elif defined(__x86_64__)
#define CLIB_DMA_RMB() CLIB_COMPILER_BARRIER ()
#else
#define CLIB_DMA_RMB() CLIB_MEMORY_BARRIER ()
#endif

/* Order CPU writes published to a DMA device before a following store. */
#if defined(__aarch64__)
#define CLIB_DMA_WMB() asm volatile ("dmb oshst" ::: "memory")
#elif defined(__x86_64__)
#define CLIB_DMA_WMB() CLIB_COMPILER_BARRIER ()
#else
#define CLIB_DMA_WMB() CLIB_MEMORY_STORE_BARRIER ()
#endif

/*
 * Order preceding normal-memory stores before a following MMIO write.  MMIO
 * is device/uncached memory and its accesses may have side effects; this
 * barrier does not make it interchangeable with DMA memory.
 */
#if defined(__aarch64__)
#define CLIB_MMIO_WMB() asm volatile ("dmb oshst" ::: "memory")
#else
#define CLIB_MMIO_WMB() CLIB_MEMORY_STORE_BARRIER ()
#endif

/* Flush stores from CPU write buffers. */
static_always_inline void
clib_flush_store_buffers (void)
{
#if defined(__aarch64__)
  asm volatile ("dsb st" ::: "memory");
#else
  CLIB_MEMORY_STORE_BARRIER ();
#endif
}

/* Arranges for function to be called before main. */
#define INIT_FUNCTION(decl)			\
  decl __attribute ((constructor));		\
  decl

/* Arranges for function to be called before exit. */
#define EXIT_FUNCTION(decl)			\
  decl __attribute ((destructor));		\
  decl

always_inline uword
pow2_mask (uword x)
{
#ifdef __BMI2__
  return _bzhi_u64 (-1ULL, x);
#endif
  /* a shift by the type width is undefined, bzhi returns all ones there */
  return x < uword_bits ? ((uword) 1 << x) - (uword) 1 : ~(uword) 0;
}

#include <vppinfra/bitops.h>

always_inline uword
min_log2 (uword x)
{
  uword n;
  n = count_leading_zeros (x);
  return BITS (uword) - n - 1;
}

always_inline uword
max_log2 (uword x)
{
  uword l = min_log2 (x);
  if (x > ((uword) 1 << l))
    l++;
  return l;
}

always_inline u64
min_log2_u64 (u64 x)
{
  if (BITS (uword) == 64)
    return min_log2 (x);
  else
    {
      uword l, y;
      y = x;
      l = 0;
      if (y == 0)
	{
	  l += 32;
	  x >>= 32;
	}
      l += min_log2 (x);
      return l;
    }
}

always_inline uword
max_pow2 (uword x)
{
  uword y = (uword) 1 << min_log2 (x);
  if (x > y)
    y *= 2;
  return y;
}

always_inline uword
is_pow2 (uword x)
{
  return 0 == (x & (x - 1));
}

always_inline uword
round_down_pow2 (uword x, uword pow2)
{
  return (x) & ~(pow2 - 1);
}

always_inline uword
round_pow2 (uword x, uword pow2)
{
  return (x + pow2 - 1) & ~(pow2 - 1);
}

always_inline u64
round_pow2_u64 (u64 x, u64 pow2)
{
  return (x + pow2 - 1) & ~(pow2 - 1);
}

always_inline uword
first_set (uword x)
{
  return x & -x;
}

always_inline f64
flt_round_down (f64 x)
{
  return (int) x;
}

always_inline word
flt_round_nearest (f64 x)
{
  return (word) (x + .5);
}

always_inline f64
flt_round_to_multiple (f64 x, f64 f)
{
  return f * flt_round_nearest (x / f);
}

always_inline uword
extract_bits (uword x, int start, int count)
{
#ifdef __BMI__
  return _bextr_u64 (x, start, count);
#endif
  return (x >> start) & pow2_mask (count);
}

#define clib_max(x,y)				\
({						\
  __typeof__ (x) _x = (x);			\
  __typeof__ (y) _y = (y);			\
  _x > _y ? _x : _y;				\
})

#define clib_min(x,y)				\
({						\
  __typeof__ (x) _x = (x);			\
  __typeof__ (y) _y = (y);			\
  _x < _y ? _x : _y;				\
})

#define clib_clamp(x,lo,hi)			\
({						\
  __typeof__ (x) _x = (x);			\
  __typeof__ (lo) _lo = (lo);			\
  __typeof__ (hi) _hi = (hi);			\
  _x < _lo ? _lo : (_x > _hi ? _hi : _x);	\
})

#define clib_abs(x)				\
({						\
  __typeof__ (x) _x = (x);			\
  _x < 0 ? -_x : _x;				\
})

static_always_inline u64
u64_add_with_carry (u64 *carry, u64 a, u64 b)
{
#if defined(__x86_64__)
  unsigned long long v;
  *carry = _addcarry_u64 (*carry, a, b, &v);
  return (u64) v;
#elif defined(__clang__)
  unsigned long long c;
  u64 rv = __builtin_addcll (a, b, *carry, &c);
  *carry = c;
  return rv;
#else
  u64 rv = a + b + *carry;
  *carry = rv < a;
  return rv;
#endif
}

static_always_inline u64
u64_sub_with_borrow (u64 *borrow, u64 x, u64 y)
{
#if defined(__x86_64__)
  unsigned long long v;
  *borrow = _subborrow_u64 (*borrow, x, y, &v);
  return (u64) v;
#elif defined(__clang__)
  unsigned long long b;
  u64 rv = __builtin_subcll (x, y, *borrow, &b);
  *borrow = b;
  return rv;
#else
  unsigned long long rv = x - (y + *borrow);
  *borrow = rv >= x;
  return rv;
#endif
}

/* Standard standalone-only function declarations. */
#ifndef CLIB_UNIX
void clib_standalone_init (void *memory, uword memory_bytes);

void qsort (void *base, uword n, uword size,
	    int (*)(const void *, const void *));
#endif

#include <vppinfra/byte_order.h>
#endif /* included_clib_h */
