.. _mem_heap:

Heap Allocator
==============

The heap allocator implements the ``clib_mem_*`` heap API of vppinfra
(``clib_mem_alloc``, ``clib_mem_free``, ``clib_mem_heap_alloc_aligned``,
``clib_mem_create_heap``, ...). It replaces dlmalloc and adds:

- NUMA awareness: memory of a heap is placed on the NUMA node of the thread
  which allocates it.
- Per-thread caches: the common small allocation and free take no lock.
- Return of free memory to the kernel.

The API is unchanged, existing callers need no changes. dlmalloc can still be
selected at build time with the ``VPP_USE_DLMALLOC`` CMake option.

Creating heaps
--------------

``clib_mem_create_heap (base, size, is_locked, fmt, ...)`` creates a heap
which keeps its memory small: no thread caches and one arena for all NUMA
nodes. ``clib_mem_create_heap_ex`` takes a ``clib_mem_create_heap_args_t``
and can turn these features on, as ``clib_mem_init`` does for the main heap:

.. code-block:: c

   h = clib_mem_create_heap_ex (&(clib_mem_create_heap_args_t){
     .size = 64 << 20,
     .name = "my heap",
     .thread_cache = 1,
     .numa = 1,
   });

=====================  =====================================================
``base``, ``size``     memory of the heap, ``base`` 0 lets the allocator map
                       it
``log2_page_sz``       page size of memory mapped by the allocator, the
                       default page size if not set
``unlocked``           the caller serializes access, the heap takes no locks
                       and has no thread caches
``thread_cache``       per-thread caches, the common allocation and free take
                       no lock
``numa``               an arena per NUMA node, memory is bound to the node
                       of the thread which allocates it
``no_return_pages``    free pages stay mapped, so they don't have to be
                       faulted in again
``collapse``           densely used memory is collapsed to transparent
                       hugepages
``populate``           all pages are faulted in when the heap is created
=====================  =====================================================

Thread caches and NUMA arenas need a heap of 16 MiB or more mapped by the
allocator, thread caches also a locked one, and NUMA arenas at least 8
segments per node; elsewhere the flags are ignored.
Pages are returned only for heaps mapped by the allocator with normal pages,
and collapsed only in such heaps of 16 MiB or more with 4 KiB pages. Only
heaps mapped by the allocator are populated, with
``madvise (MADV_POPULATE_WRITE)``, which needs Linux 5.14; ``show memory``
shows ``populated`` if that worked.

The main heap has thread caches, NUMA arenas, returns pages and collapses.
``clib_mem_init_ex`` takes ``no_thread_cache``, ``no_return_pages``,
``no_collapse`` and ``populate`` to change that, which vpp sets from the
``memory: main-heap`` section of its YAML config.
The flags are read when the heap is created, the allocation paths don't
check them.

Heap layout
-----------

A heap is one contiguous region of memory, either mapped by the allocator
(``clib_mem_create_heap (0, size, ...)``) or provided by the caller, for
example a shared memory segment. A heap never grows.

All metadata lives inside the region, so a heap in shared memory can be used
by all processes which map it at the same address. The region starts with the
heap header, followed by:

- one 16 byte descriptor per 4 KiB block of the heap,
- the segment tables,
- the data blocks.

Objects carry no header. The block descriptor of an object's address tells
whether the block belongs to a slab of small objects or to a run of blocks of
one large object, its size and its NUMA node. ``clib_mem_size (p)`` finds the
heap of ``p`` by checking the active heap, the main heap and then a
process-wide list of heaps created by the process.

Segments and NUMA nodes
-----------------------

The data blocks are grouped in segments of 4 MiB, or of one page if the heap
uses larger pages. A heap provided by the caller, and a heap of less than
16 MiB mapped by the allocator, is one segment.

Each NUMA node has its own arena with its own lock. An arena takes free
segments from the heap's pool as it needs them, and binds each new segment to
its node with ``mbind (MPOL_PREFERRED)``. ``MPOL_PREFERRED`` falls back to
another node instead of failing, for example when a node has no free
hugepages. Memory is not split between nodes in advance.

An allocation goes to the arena of the calling thread's node
(``os_get_numa_index ()``). A reallocation stays on the node of the original
object. A free returns the object to the arena which owns it, whichever thread
frees it.

An arena which is out of memory, with nothing left in the heap's pool, takes
it from the arenas of the other nodes: memory of another node is better than
none.

A thread can choose the node of its allocations and reallocations with
``clib_mem_set_numa ()``, for example the main thread when it builds the data
of a worker on another node:

.. code-block:: c

   u8 old = clib_mem_set_numa (numa);
   v = vec_dup (v);
   clib_mem_set_numa (old);

Only heaps created with ``numa``, like the main heap, mapped by the allocator
with at least 8 segments per node, on systems with more than one node, have
more than one arena. An arena keeps segments for slabs, for large runs and a
spare one, so with fewer segments, like a 4 GiB heap of 1 GiB pages, the
nodes would keep the heap's memory from each other. Heaps provided by the
caller are never bound.

Small objects
-------------

Objects of up to 32 KiB come from slabs. There are 40 size classes: multiples
of 16 bytes up to 128 bytes, then four classes per power of two. A slab is a
run of blocks which holds objects of one size class, and keeps its free
objects in a bitmap in the last 64 bytes of the slab. A request with alignment
above 16 bytes uses the smallest class whose size is a multiple of the
alignment.

In heaps of less than 16 MiB a slab takes at most 1/64 of the heap. A size
class whose objects would waste more in such a slab than in whole blocks uses
large runs instead, so a small heap doesn't lose most of its memory to a few
partially used slabs.

Each thread has a cache of free objects per heap and size class. Allocation
and free use only the cache, without a lock, when the object belongs to the
thread's node. An empty cache is refilled from the slabs with half a cache of
objects in one locked operation, and a full cache returns half of its objects
the same way. Converting the slab bitmap to object pointers uses vector
compress instructions when the CPU has them.

A thread gets a cache slot on its first cached allocation. The number of
slots has no limit, and a slot is reused after its thread exits; at exit the
thread's caches are returned to the slabs. Only heaps created with
``thread_cache``, like the main heap, have caches. Heaps provided by the
caller and heaps created unlocked never have them, since their objects may be
freed by other processes, and neither do heaps of less than 16 MiB, where a
cache would keep a large part of the heap.

Large and huge objects
----------------------

Objects above 32 KiB, and objects with an alignment of 4 KiB or more, use runs
of whole blocks. Free runs are kept per segment in size buckets, and freeing a
run merges it with free neighbours. A run is taken from the start of a free
run, so the object can later grow in place into the rest, and the arena first
tries the free run it used last. A large object can grow and shrink in place
when the blocks after it are free.

The thread cache also keeps up to two freed runs per size up to 256 KiB, at
most 1 MiB per thread, so allocating and freeing such objects takes no lock.

Objects larger than half a segment are huge objects: they get whole segments
directly from the heap's pool. The rest of the last segment is not wasted: it
joins the object's arena and holds large runs. A huge object with an
alignment above 4 KiB starts at a segment with that alignment; heaps of
16 MiB or more are mapped aligned to their segments, so alignments up to the
segment size always find one.

A request for more than the heap holds fails, whatever its size.

Placement and fragmentation
---------------------------

To keep free memory in whole segments:

- Slabs and large runs use separate segments, so long lived small objects
  don't pin segments which large runs would leave free.
- Slab segments are taken from the bottom of the heap, segments for large runs
  and huge objects from the top.
- Within an arena, a run is taken from the lowest segment in which it fits.

Each arena keeps one free segment as a spare. Further free segments go back to
the heap's pool.

A slab which becomes empty is kept for its size class, so a burst of
allocations after a burst of frees reuses warm memory instead of building
slabs again. An arena keeps empty slabs up to 1/8 of the memory of its
slabs, and at least 1 MiB, plus a credit, and gives back the ones beyond
that as they become empty. The credit follows the allocations: memory of a
slab which was given back and is needed again is added to it at once, so a
burst which repeats keeps its slabs from the second time on. Each time as
much memory was taken for slabs as may be kept, the empty slabs which were
not needed all that time are taken off the credit, and those of the size
classes which took no slab meanwhile are given back. Frees don't change the
credit, so an arena which only frees keeps what it was allowed to keep.

When the arena needs more memory it first takes a free segment
whose pages are still resident, then empty slabs are given back, as many as
needed, and only then a segment which was never used or was returned to the
kernel. When an allocation would fail, the empty slabs and spare segments of
all arenas are given back first, and then the other arenas are tried.

Returning memory to the kernel
------------------------------

Free segments stay mapped in the heap's pool, so memory which is freed and
allocated again, like a growing vector, doesn't fault in fresh pages. The
pool keeps the pages of free segments up to 1/8 of the segments in use, and
at least 2 segments, plus a credit; a segment which is freed beyond that
gives its pages back with ``madvise (MADV_DONTNEED)``. The credit works as
the one for empty slabs: a segment whose pages were given back and which is
taken again adds to it, so memory which is freed and allocated in turns
keeps its pages from the second time on, and each time as many segments
were taken as may be kept, the ones which were not needed all that time are
taken off it and give their pages back. The thread which frees the segment
makes the system call, after it released its locks.

``clib_mem_trim ()`` gives back the empty slabs and the cached large runs of
the calling thread, and releases the free segments of the pool with
``madvise (MADV_DONTNEED)``; each arena still keeps its spare segment. Heaps
created unlocked are left alone, since their users serialize access with
their own lock, which the trim doesn't take.
Pages are released only for heaps mapped by the allocator with normal pages:
hugepages come from a preallocated pool, and memory of a shared heap may be
mapped by other processes. When the kernel refuses with ``EINVAL``, as it
does for locked pages, the heap stops returning pages.

Transparent hugepages
---------------------

A heap of small pages costs TLB misses when its data is spread over many
pages, like a large FIB. In heaps created with ``collapse``, like the main
heap, the densely used ranges of transparent hugepage size are collapsed to
transparent hugepages with ``madvise (MADV_COLLAPSE)``. This happens as the
heap grows: for each segment which is taken from the pool without its
pages, the main thread (thread index 0) looks at 2 ranges, 2 at a time when
it leaves a slow path of the allocator, so other threads never wait for the
copies. A heap which doesn't grow is not looked at; ``clib_mem_trim`` also
collapses, up to 32 ranges per call. A heap on hugepages needs none of
this.
The size is read from the kernel
(``/sys/kernel/mm/transparent_hugepage/hpage_pmd_size``), it is 2 MiB with
4 KiB pages on x86-64 and arm64. Ranges are parts of a segment, so nothing
is collapsed when a transparent hugepage is bigger than a segment (4 MiB),
like the 32 MiB and 512 MiB ones of arm64 kernels with 16 KiB and 64 KiB
pages, or when the kernel has none. The numbers below are for 2 MiB:

- Only ranges of used segments with at most 1/16 of their pages not
  resident (32 pages) are collapsed. The collapse fills in the missing
  pages, so it adds at most 128 KiB to each 2 MiB range, and sparse memory
  like the unused tail of a big vector stays as it is.
- Each collapse copies up to 2 MiB, so the main thread collapses at most 2
  ranges at a time, and a trim at most 32.
- A trim asks the kernel for the resident pages of at most 512 ranges. The
  ranges are looked at in turns, each call goes on where the last one
  stopped.
- A range which fails to collapse is left for a later turn, the ranges after
  it are still tried.
- Page faults stay 4 KiB, so allocation never waits for the kernel to
  compact memory, as it may with ``MADV_HUGEPAGE``.
- A segment returned to the kernel gives its hugepages back; its ranges are
  collapsed again when they are used densely again.
- If no hugepage is available, the range is tried again in a later turn. Kernels before
  Linux 6.1, and systems with transparent hugepages set to ``never``, return
  ``EINVAL``; the heap then turns collapsing off and stays on 4 KiB pages.

Statistics
----------

``show memory`` shows, for each heap, the used, free and returned memory, and
for each NUMA node the number of segments, the number of slabs, the memory in
empty slabs and the memory used by large and huge objects.

``show memory verbose`` (verbose level 2) adds, for each NUMA node, a table of
the size classes: slabs, objects, objects used, free in slabs and kept by
thread caches, and the memory of the slabs. For each thread cache it shows
the thread which used it last, the cached small objects and large runs, and
how often it was refilled and flushed, and a table of the cached objects of
each class by thread. Caches are read without their lock, so these counts
are approximate. An unlocked heap has no lock to take, so all of this is
read from counters (``class_slabs``, ``class_free``), never by walking the
slab lists, which the thread using the heap may change meanwhile.

``clib_mem_heap_get_stats`` takes these numbers as a
``clib_mem_heap_stats_t``: the totals, and for each NUMA node its segments,
slabs and memory, with the size classes and the thread caches when asked for.
Its vectors are allocated before anything is read, so taking the snapshot
doesn't change what it reads; the formatting functions only lay out a
snapshot. ``styled_format_clib_mem_heap`` gives the output as styled text,
for ``styled_text_add``'s ``%T``; ``show memory`` uses it.
``format_clib_mem_heap`` with verbose level 3 also shows the free runs per
size bucket and the state of each segment (``s`` slab, ``l`` large, ``H``
huge, ``.`` free, ``_`` free and not resident). Heaps with ``collapse``
also show the memory collapsed to transparent hugepages.

Logging
-------

Heap events go to a callback which the application sets with
``clib_mem_set_log_cb``. ``clib_mem_set_log_level`` sets the most detailed
level passed to it, warn by default:

=========  ===============================================================
level      events
=========  ===============================================================
warn       failed NUMA bindings and page returns, a heap which cannot be
           created
info       a heap created or destroyed
notice     collapsing turned off, transparent hugepages not available;
           returning pages turned off, the kernel can't drop them
debug      memory which a trim returned to the kernel, ranges collapsed,
           a collapse which failed
=========  ===============================================================

The callback is never called with a heap lock held, so it may allocate.
Events raised while the callback of the same thread runs are dropped.
NUMA binding and page return can fail on any thread, also inside an
allocation with a lock held, so the thread logs the failure, with its
``errno``, before the call returns, once it holds no lock. The failures are
also counted in the heap, and ``show memory`` shows these counts when they
are not zero. Running out of memory is reported on
stderr, since the callback would allocate from the exhausted heap.

vlib logs the events in the ``mem`` log class, so ``set logging class mem
level debug`` shows all of them, from all threads.

Implementation details
----------------------

This section describes how the allocator works inside, for those who change
or debug it. The code is in ``src/vppinfra``: ``mem_heap.c`` has the
allocation and free paths, ``mem_heap_create.c`` creates and destroys heaps,
``mem_heap_stats.c`` has the statistics and their output, and
``mem_heap_internal.h`` has the structures they share. With
``VPP_USE_DLMALLOC`` the same API is built from ``mem_dlmalloc.c`` instead.

Sizes and counts which are powers of two are kept as log2 constants
(``CLIB_MEM_LOG2_BLOCK_SZ``, ``CLIB_MEM_LOG2_MIN_SEG_SZ``, ...), so the
datapath uses shifts and masks only.

Heap metadata
~~~~~~~~~~~~~

The metadata takes the first blocks of the heap region, in this order:

=====================  ==================================================
``clib_mem_heap_t``    flags, sizes, pointers to the tables below, the
                       heap lock and the heap name
arenas                 one ``clib_mem_arena_t`` per NUMA node, each
                       aligned to a cache line
block descriptors      one 16 byte ``clib_mem_block_t`` per 4 KiB block
segment tables         ``seg_state``, ``seg_numa`` and ``seg_kind``, one
                       byte per segment each
segment bitmaps        the pool bitmap of free segments, and for each
                       arena and segment kind the segments with free runs,
                       and for each of its buckets the segments with free
                       runs of that bucket
free run buckets       one ``clib_mem_seg_runs_t`` per segment
collapsed ranges       a bit per hugepage range, only with ``collapse``
=====================  ==================================================

The descriptors take 16 bytes per 4 KiB block. Together with the per-segment
tables this is about 0.4% of the heap. The metadata blocks are marked
``CLIB_MEM_BLOCK_META``. They belong to the arena of the thread which created
the heap, and the rest of their last segment becomes a free run of that arena.

Pointers in the metadata point into the heap region itself. A shared heap
therefore has to be mapped at the same address in every process.

Block descriptors
~~~~~~~~~~~~~~~~~

The descriptor of block ``i`` is ``h->blocks[i]``, and the block index of an
address is ``(p - h->data) >> CLIB_MEM_LOG2_BLOCK_SZ``. A descriptor holds:

- ``kind``: unused, meta, free, slab, large or huge.
- ``is_head``: set on the first block of a run.
- ``n``: on the head block, the length of the run in blocks. On any other
  block, its distance to the head.
- ``arena``: the arena which owns the block.
- ``size_class``: the size class of a slab, or the size bucket of a free run.
- On the head block, either the ``next`` and ``prev`` links of a free run's
  bucket list, or the pointer to a slab's record.

Only the head and the last block of a run are kept up to date. The last block
lets a run which is being freed find the head of a free run before it, so the
two merge. A free run after it is found through its own head block.

Slabs mark more blocks than that, so that an object pointer finds its slab:

- Classes below 4 KiB mark every block of the slab.
- Bigger classes mark only the blocks where an object starts, plus the last
  block.

Finding the slab of an object is one descriptor load. If the block is not
the head, ``b -= b->n`` reaches the head.

Segments
~~~~~~~~

``seg_state`` tells what a segment is used for:

==========================  ========================================================
arena index                 owned by that arena
``0x40 | arena``            filled by a huge object of that arena
``CLIB_MEM_SEG_FREE``       in the pool, pages resident
``CLIB_MEM_SEG_UNUSED``     in the pool, never used since the heap was created
``CLIB_MEM_SEG_RETURNED``   in the pool, pages given back with ``madvise``
``CLIB_MEM_SEG_RETURNING``  being given back, out of the pool while ``madvise`` runs
==========================  ========================================================

``seg_free_bmp`` has a bit for each segment in the pool. ``seg_numa`` is the
node a segment is bound to, and the bind is skipped when it already matches.
A bind which fails leaves it as it was, so the next owner tries again.
``seg_kind`` is ``CLIB_MEM_SEG_KIND_SLAB`` or ``CLIB_MEM_SEG_KIND_LARGE``.
Heaps with fewer than 4 segments use one kind only, since they have no room
to keep the kinds apart.

A heap mapped by the allocator uses segments of
``max (CLIB_MEM_LOG2_MIN_SEG_SZ, log2 page size)``, if it is at least 16 MiB
(``clib_mem_log2_min_segmented_heap_sz``), and is mapped aligned to them. It
has an arena per node only with at least 8 segments per node
(``clib_mem_log2_min_segs_per_arena``). Smaller heaps, and heaps provided
by the caller, are a single segment. They have no huge objects, one arena
and no thread caches, so the largest object is almost the whole heap. A heap
provided by the caller is also never bound and never returns pages.

Size classes
~~~~~~~~~~~~

``clib_mem_classes_init`` computes the class tables once per process.
Class ``c`` has this size:

- ``c < 8``: ``16 * (c + 1)``, so 16 to 128 bytes;
- otherwise, with ``j = c - 8`` and ``p = 128 << (j >> 2)``:
  ``p + (p >> 2) * ((j & 3) + 1)``, so 160, 192, 224, 256, 320 and so on, up
  to 32 KiB for class 39.

``clib_mem_size_to_class`` looks up sizes up to 1 KiB in the 65 entry
``class_by_16`` table. Above 1 KiB it computes the class from ``min_log2
(size - 1)`` and the two bits after the top bit. An alignment above 16 bytes
maps the class through ``align_class[max_log2 (align) - 5]`` to the smallest
class whose size is a multiple of the alignment. An alignment which is not a
power of 2 is rounded up to one, here and for runs of blocks. Each class has
``class_size``, ``class_cache_sz`` and ``class_recip``.

The slab layout depends on the heap, so ``clib_mem_heap_slab_init`` keeps
it in the heap: ``slab_blocks`` and ``slab_n_objs`` per class, and
``max_class``. A slab is at most ``n_blocks >> clib_mem_log2_heap_slab_ratio``
blocks (1/64 of the heap), and at most 64 blocks. Within that limit it is
the smallest run of blocks which:

- holds at least 8 objects,
- wastes at most 1/8 of its space, and
- is at least 4 blocks long (``clib_mem_log2_min_slab_blocks``) or already
  holds the 256 objects of a full bitmap.

Fewer, bigger slabs are cheaper to build, to give back and to fault in. Small
classes still get one block, for example 16 bytes, which fills the bitmap with
252 objects in 4 KiB. The 32 KiB class finds no such slab: its objects fill
64 blocks, so the record would take the room of the 8th one. Its slab is
65 blocks, 8 objects and the record.

A heap of less than 16 MiB, where the limit is below 64 blocks, can't afford
a partly used big slab for every class: there a slab is the smallest run
which holds at least 2 objects and wastes at most 1/16 of its space.

When the limit leaves no such slab, the class gets the slab with the least
waste per object. If that is still more than a run of whole blocks would
waste, the class and all classes above it use large runs; ``max_class`` is
the last class with slabs. Allocation compares the class with ``max_class``
only; a thread cache hit skips even that, since classes above ``max_class``
are never cached.

A slab class request which fails because no slab fits takes a large run of
the class size instead, in ``clib_mem_small_alloc_as_large``, from a segment
for large runs or, if there is none, from what is free in a slab segment.
When no run fits either, it takes a free object from a partly used slab of a bigger
class, if that class has at least the alignment of the requested one: the
objects of a slab are aligned to the lowest set bit of their size. Then it
takes an object of the class from the slabs of the other arenas, then a run
of the other arenas, and last an object of a bigger class from them. This is on
the slow path only, after the refill failed.

Slabs
~~~~~

The last 64 bytes of a slab hold its record, ``clib_mem_slab_t``:

- a 256 bit bitmap of free objects,
- the ``next`` and ``prev`` links of the arena's list,
- the start address, head block, free count and size class.

The waste limit counts the record's 64 bytes.

Each arena has two lists per class:

- ``partial``: slabs with free objects.
- ``empty``: slabs whose objects are all free.

A slab whose last object is freed moves to ``empty``, and stays there until
the class needs objects again or the arena needs memory.

``clib_mem_slab_get_objs`` takes objects in batches, with the arena locked.
It walks the bitmap 64 bits at a time and claims as many set bits as it
needs. When the word has more, the lowest ``n`` are picked, with
``_pdep_u64`` on CPUs with BMI2.
The claimed bits turn into object pointers one of two ways:

- With 8 or fewer objects still wanted, a scalar loop uses
  ``count_trailing_zeros``.
- Otherwise ``clib_compress_u8_x64`` uses the bits as a mask over a table of
  indices 0 to 255, so on AVX-512 VBMI2 one instruction turns 64 bits into
  object indices.

``clib_mem_slab_put_objs`` finds the object index without a division:
``((p - start) * class_recip) >> 32``, where ``class_recip`` is
``2^32 / size + 1``. This is exact for any offset inside a slab.

Free runs and buckets
~~~~~~~~~~~~~~~~~~~~~

Free runs of blocks are kept in size buckets with four buckets per power of
two. A run of ``n`` blocks goes to bucket ``n`` if ``n < 4``. Otherwise it
goes to ``4 * (log2 (n) - 1)`` plus the two bits after the top bit of ``n``.
There are 128 buckets (``CLIB_MEM_N_BUCKETS``).

Each segment keeps, in its ``clib_mem_seg_runs_t``, a 128 bit bitmap of
non-empty buckets and the head of each bucket's list. Each arena keeps, per
segment kind:

- ``bucket_bmp``: buckets which are non-empty in any of its segments, with
  ``bucket_count`` as the count behind each bit;
- ``seg_bmp``: segments which have any free run;
- ``bucket_segs``: for each bucket, the segments which have a free run of
  that bucket.

A search for ``n`` blocks rounds ``n`` up to a bucket, so every run in the
bucket fits. If the arena's ``bucket_bmp`` has no fitting bucket, the search
fails without walking segments. Otherwise it takes the lowest segment of
the ``bucket_segs`` of all fitting buckets, and in it the first run of the
first fitting bucket. This keeps used memory at the bottom of each kind, and
higher segments become free as a whole. Segments which only have smaller
runs are never looked at, so the search doesn't get slower as the heap
fragments.

Runs in the bucket of ``n`` itself may also be long enough. When no larger
bucket has a run, ``clib_mem_bucket_find_fit`` walks the lists of that bucket
for one, in the segments of its ``bucket_segs``, before the arena takes more
memory. Without it, a heap whose only
free run is 63 blocks could not allocate 57.

The arena remembers the run it used last, ``last_run``. The next allocation
of that kind tries it before any search.

All runs at least as large as the largest possible request share one bucket,
``top_bucket``, which starts at ``top_run``. For a heap of more than one
segment the largest request is half a segment, since bigger ones are huge
objects. A whole free segment and the big remainders left after splitting it
therefore stay in the same bucket while they shrink and grow. Most splits and
merges change only the length in the head and last descriptors, without list
operations.

``clib_mem_run_alloc`` takes ``n`` blocks from the start of a free run, aligned
up to ``a_blocks`` blocks of the actual address. The head of the rest moves
up (``clib_mem_run_move_head``). Blocks skipped for the alignment stay in the
old run, which is only resized, and the rest becomes a new free run. The
run is searched with room for any alignment, ``n + a_blocks - 1`` blocks.
When there is none, ``clib_mem_run_find_aligned`` walks the runs of at least
``n`` blocks for one which holds the object where it is aligned.

``clib_mem_run_free`` merges with free neighbours inside the segment. It has
three ways to do it:

- With a free run before it, that run is resized in place.
- With only a free run after it, that run grows down and its head moves
  (``clib_mem_run_move_head``).
- Otherwise it inserts a new run.

When the result is a whole free segment and the arena already has a free
segment, the result goes back to the pool (``clib_mem_seg_release``). Each
arena keeps one spare this way.

Getting memory for an arena
~~~~~~~~~~~~~~~~~~~~~~~~~~~

``clib_mem_run_find`` is the slow path when no free run fits. It tries, in
order, until a run fits:

#. A segment of the pool whose pages are resident
   (``clib_mem_seg_acquire (..., resident = 1)``). Slab segments are taken
   from the bottom of the heap, large run segments from the top.
#. The arena's spare segment of the other kind, which changes kind
   (``clib_mem_seg_convert``).
#. Empty slabs, from the largest class down
   (``clib_mem_release_empty_slabs``). It stops as soon as a run of the
   wanted bucket fits, or for a large run as soon as the arena has a whole
   free segment.
#. A segment of the pool which was never used or was given back to the
   kernel. Its pages have to be faulted in again.

A segment taken from the pool is bound to the arena's node with ``mbind``
(``MPOL_PREFERRED``, ``MPOL_MF_MOVE``) when ``seg_numa`` differs. It is then
inserted as one free run.

If an arena still finds nothing, the allocation calls ``clib_mem_heap_trim
(h, 1, 0)`` and tries once more. That gives back the calling thread's cached
objects and runs, and the empty slabs and spare segments of all arenas, to
the pool, where the failing arena can take them. If that fails too, a large
run is taken from the first other arena which has one, and then from a
segment of the other kind: the kind says where an object should go, not
where it has to, so a heap which is out of whole segments still uses what is
free in its slab segments. In the same way an object which would get whole
segments for its alignment, when there are none, takes a free run of its
arena which holds it where it is aligned.

An arena which finds nothing remembers the length of the run it could not
get, per segment kind (``exhausted_run``). Until memory is freed to the
arena or a segment goes to the pool (``h->pool_epoch``), no run of that
length or more can be had, so requests for one fail at once instead of
searching again. This keeps allocations of a node whose arena is out of
memory, which are served by the other arenas, from paying for a search each
time.

Huge objects
~~~~~~~~~~~~

A request is huge when it is larger than half a segment, alignment included,
in a heap of more than one segment. ``clib_mem_huge_claim`` scans the pool
bitmap from the top for enough consecutive free segments whose first segment
has the requested alignment. It first looks for twice as many and takes the
lower half, so the object can grow in place; only when no such range is left
does it take an exact fit. It marks the segments ``0x40 | arena`` under the
heap lock. The segments are bound to the arena's node, from the first one
which is not on it yet.

The object's descriptor keeps its exact length. When the object doesn't fill
its last segment, ``clib_mem_huge_tail_attach`` gives that segment to the
object's arena: it becomes an arena segment of large runs, and the blocks
after the object are a free run in it. The object is marked under the arena
lock, so a free of the run after it can't merge into the object. Whether the
last segment is shared this way is told by its state: an arena index rather
than ``0x40 | arena``. Freeing the object gives its other segments back to
the pool and frees its blocks in the last segment like a large run, so the
segment returns to the pool once it is free as a whole.

The arena's ``huge_blocks`` counts the blocks of huge objects. It is updated
with atomics, since huge objects are allocated without the arena lock.

If the claim fails, ``clib_mem_heap_trim (h, 1, 0)`` releases the spare
segments of all arenas and the claim is tried again.

Reallocation
~~~~~~~~~~~~

``clib_mem_heap_realloc_aligned`` keeps the object where it is when it can:

- A slab object stays if the new size still fits its class and is more than
  half of it; a smaller one moves to a smaller class.
- A new size of 16 KiB or less always moves to a slab, so a shrinking large
  object does not keep its run.
- A large object shrinks by freeing its tail. It grows by taking the free run
  right after it in the same segment, if that run is long enough.
- A huge object shrinks by giving the segments it no longer needs back to
  the pool, and its blocks in the new last segment become a free run. It
  grows within its last segment when the run after it is free and long
  enough, and beyond it when the rest of the last segment and the following
  segments are free. The last segment of the heap may be shorter than the
  others, so the object must also end inside the heap.

An object which has the new size already stays as well, unless it lacks the
alignment asked for.

Otherwise the new object is allocated on the arena of the old one, or on the
node chosen with ``clib_mem_set_numa``. If the heap has no room for it, an
object which only shrinks stays where it is. The data is then copied and the old
object freed.

Thread caches
~~~~~~~~~~~~~

The thread's state is in ``clib_mem_thread_main``, a TLS variable with the
initial-exec model (``__clib_tls_initial_exec``), so access is a single load
relative to the thread pointer. It holds the active heap, the cache slot,
the cache in use with its heap, heap id, arena and NUMA node, and
``alloc_numa`` for ``clib_mem_set_numa``.

Cache slots:

- A thread gets a slot from a process-wide bitmap, which doubles when full.
- A pthread key destructor (``clib_mem_thread_exit``) flushes the thread's
  caches in all heaps and frees the slot.

Per-heap cache table:

- Each heap has a table of caches indexed by slot, ``h->caches``.
- A cache is allocated from the heap itself, on the thread's arena.
- The table grows by doubling under the heap lock. The old table is never
  freed, since other threads may still read it without a lock.

Binding a cache:

- The fast path uses the cache when ``cache_heap``, ``cache_heap_id`` and
  ``cache_numa`` match.
- The heap id catches a heap which was destroyed while another one was
  created at the same address.
- The NUMA check catches a thread which moved to another node. Its cache is
  then flushed and rebound to that node's arena.
- The exported alloc and free functions handle cache hits inline, with no
  stack frame, and call out of line functions for everything else.

Each cache keeps, per size class, a stack of up to ``class_cache_sz``
objects. That is 64 KiB worth of objects, at least 16 and at most 64:

- Allocation pops from the stack.
- An empty stack is refilled with half of ``class_cache_sz`` objects in one
  locked ``clib_mem_slab_get_objs``.
- A free of an object of the cache's arena pushes it.
- A full stack first returns its older half to the slabs in one locked
  operation.
- Objects of another arena are freed straight to their arena, under its
  lock.
- An allocation for a node other than the cache's, because of
  ``clib_mem_set_numa``, bypasses the cache and takes one object under the
  arena's lock.

The cache also keeps large runs of 9 to 64 blocks, two per length and at most
256 blocks in all (``clib_mem_log2_cache_large_blocks``). A cached run keeps
its descriptor marked large, so it never merges while it is in the cache.

Locking
~~~~~~~

All locks are one byte spinlocks. A thread which waits for one calls
``sched_yield`` every 256 spins (``clib_mem_log2_spins_per_yield``), since a
thread which is not pinned may be preempted while it holds the lock:

- The arena lock protects the arena's runs, buckets, slab lists and counters.
- The heap lock protects the segment pool (``seg_state``, ``seg_free_bmp``)
  and the cache table.
- The process-wide lock protects changes of the heap registry, and the slot
  bitmap. Searches of the registry take no lock.

The order is process lock, then arena lock, then heap lock. Taking a segment
from the pool, or giving one back, takes the heap lock while the arena lock
is held. ``clib_mem_return_free_segs`` drops the heap lock around each
``madvise`` and keeps the segment in the ``RETURNING`` state meanwhile, so no
arena takes it. An allocation which finds no memory waits until no segment
is in that state (``h->n_returning``) before it tries for the last time, so
it doesn't fail for a segment which is free.

Heaps created unlocked take no locks and have no caches.

Finding the heap of an object
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``clib_mem_free``, ``clib_mem_size`` and ``clib_mem_realloc`` get no heap.
``clib_mem_heap_find`` checks the given or active heap first, then the main
heap, then binary searches the process-wide registry of heaps, sorted by
address.

The search takes no lock, so threads which free objects of another heap
don't contend:

- Each registry entry holds the start and end of its heap, so the search
  never reads the header of a heap, which another thread may be destroying
  and unmapping.
- Adding and removing a heap happen under the process-wide lock, and
  increment the registry's ``seq`` before and after the change. A search
  which sees an odd ``seq``, or a ``seq`` that changed while it ran, starts
  again. It also checks ``seq`` after it read the array and the number of
  heaps and before it uses them, since an old array is too short for a new
  number.
- When the registry grows, the old array is not freed, since a search may
  still be reading it. Arrays double, so all old arrays together are smaller
  than the current one.

Returning memory
~~~~~~~~~~~~~~~~

Memory comes back in stages:

#. Freed objects return to the thread cache, then to their slab.
#. A slab whose objects are all free goes to the arena's ``empty`` list.
#. Empty slabs beyond what the arena keeps are given back as they become
   empty, the others when the arena needs memory (see above) or on trim.
   Their blocks merge into free runs.
#. A whole free segment beyond the arena's one spare goes back to the pool.
   Its pages stay resident, state ``FREE``, if the pool keeps it. If not,
   it is ``RETURN_QUEUED`` and out of the pool, since the caller may hold an
   arena lock; ``clib_mem_return_queued``, which free and the slow paths of
   allocation call when they hold no lock, gives its pages back and puts it
   in the pool as ``RETURNED``.
#. ``clib_mem_trim`` gives all free segments of the pool back to the kernel.

``clib_mem_heap_trim (h, spares, return_pages)`` implements the last steps:

- It flushes the calling thread's cache. Caches of other threads are left
  alone, since they are used without a lock.
- It releases the empty slabs of all arenas.
- With ``spares``, it also gives each arena's spare segment back to the pool.
- With ``return_pages``, it returns the free segments of the pool with
  ``madvise (MADV_DONTNEED)``.

``clib_mem_trim`` passes ``spares = 0``. The allocation failure paths pass
``spares = 1``, ``return_pages = 0``.

``clib_mem_trim`` then collapses ranges with ``clib_mem_heap_collapse``.
``mincore`` tells which pages of a range are resident. The collapse runs
without the heap lock, so allocations go on. Its segment may be freed
meanwhile, but ``h->collapse_seg`` keeps trim from returning it, since
returning pages which a collapse fills in would leave them resident in a
returned segment. Returning a segment clears the bits of its ranges. There
is one ``collapse_seg``, so ``h->collapsing`` lets one thread collapse a heap
at a time; a trim of another thread skips the collapse meanwhile.
``h->collapse_next`` is the range where the next trim goes on.

Statistics and debugging
~~~~~~~~~~~~~~~~~~~~~~~~

Each arena counts:

- ``used_bytes``: slab objects by class size, plus large runs;
- the blocks in slabs, empty slabs, free runs, large runs, huge objects and
  metadata;
- the number of segments and slabs, and the slabs of each class.

A thread cache counts its refills and flushes, and keeps the thread which
used it last. These are updated on the slow paths only.

``returned_bytes`` of the heap counts the memory of ``RETURNED`` segments.
``format_clib_mem_heap`` prints these, at verbose level 2 the class and
thread cache tables, and at verbose level 3 the bucket counts and the segment
map.

Free objects and the records of released slabs are poisoned for
AddressSanitizer. Objects have no headers between them, so with
AddressSanitizer each request gets a 16 byte poisoned tail
(``CLIB_MEM_REDZONE_SZ``), which catches an overflow into the next object. A
reallocation in place poisons the old object before it shrinks or grows, so
memory it gives up is not left accessible. Heaps with tracing enabled report
every allocation and free to ``mem_trace.c``.

Tests
-----

The ``clib_mem_heap`` test of ``test_infra`` checks the allocator. The
``clib_mem_perf`` test in perf mode measures it; it is also built with
dlmalloc, for comparison:

.. code-block:: console

   $ ./bin/test_infra filter clib_mem_heap
   $ sudo ./bin/test_infra perf filter clib_mem_perf
