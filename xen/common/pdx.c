/******************************************************************************
 * Original code extracted from arch/x86/x86_64/mm.c
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; If not, see <http://www.gnu.org/licenses/>.
 */

/* Trim content when built for the test harness. */
#ifdef __XEN__
#include <xen/init.h>
#include <xen/mm.h>
#include <xen/bitops.h>
#include <xen/nospec.h>
#include <xen/param.h>
#include <xen/pfn.h>
#include <xen/sections.h>
#include <xen/sort.h>

/**
 * Maximum (non-inclusive) usable pdx. Must be
 * modifiable after init due to memory hotplug
 */
unsigned long __read_mostly max_pdx;

unsigned long __read_mostly pdx_group_valid[BITS_TO_LONGS(
    (FRAMETABLE_NR + PDX_GROUP_COUNT - 1) / PDX_GROUP_COUNT)] = { [0] = 1 };

bool __mfn_valid(unsigned long mfn)
{
    bool invalid = mfn >= max_page;

#ifdef CONFIG_PDX_MASK_COMPRESSION
    invalid |= mfn & pfn_hole_mask;
#elif defined(CONFIG_PDX_OFFSET_COMPRESSION)
    {
        unsigned long base = pfn_bases[PFN_TBL_IDX(mfn)];

        invalid |= mfn < base || mfn >= base + pdx_region_size;
    }
#endif

    if ( unlikely(evaluate_nospec(invalid)) )
        return false;

    return test_bit(pfn_to_pdx(mfn) / PDX_GROUP_COUNT, pdx_group_valid);
}

void set_pdx_range(unsigned long smfn, unsigned long emfn)
{
    unsigned long idx, eidx;

    idx = pfn_to_pdx(smfn) / PDX_GROUP_COUNT;
    eidx = (pfn_to_pdx(emfn - 1) + PDX_GROUP_COUNT) / PDX_GROUP_COUNT;

    for ( ; idx < eidx; ++idx )
        __set_bit(idx, pdx_group_valid);
}

#endif /* __XEN__ */

#ifndef CONFIG_PDX_NONE

#ifdef CONFIG_X86
# include <asm/e820.h>
# define MAX_PFN_RANGES E820MAX
#elif defined(CONFIG_HAS_DEVICE_TREE_DISCOVERY)
# include <xen/bootinfo.h>
# define MAX_PFN_RANGES NR_MEM_BANKS
#endif

#ifndef MAX_PFN_RANGES
# error "Missing architecture maximum number of RAM ranges"
#endif

/* Some functions should be init when not using PDX mask compression. */
#ifndef CONFIG_PDX_MASK_COMPRESSION
# define __init_or_mask_compr __init
#else
# define __init_or_mask_compr
#endif

/* Generic PFN compression helpers. */
static struct pfn_range {
    unsigned long base_pfn, pages;
} ranges[MAX_PFN_RANGES] __initdata;
static unsigned int __initdata nr_ranges;

static bool __initdata pdx_compress = true;
boolean_param("pdx-compress", pdx_compress);

void __init pfn_pdx_add_region(paddr_t base, paddr_t size)
{
    /* Without ranges there's no PFN compression. */
    if ( !size || !pdx_compress )
        return;

    if ( nr_ranges >= ARRAY_SIZE(ranges) )
    {
        ASSERT((nr_ranges + 1) > nr_ranges);
        nr_ranges++;
        return;
    }

    ranges[nr_ranges].base_pfn = PFN_DOWN(base);
    ranges[nr_ranges++].pages = PFN_UP(base + size) - PFN_DOWN(base);
}

/* Sets all bits from the most-significant 1-bit down to the LSB */
static uint64_t __init_or_mask_compr fill_mask(uint64_t mask)
{
    while (mask & (mask + 1))
        mask |= mask + 1;

    return mask;
}

/**
 * Calculates a mask covering "moving" bits of all addresses of a region
 *
 * The i-th bit of the mask must be set if there's 2 different addresses
 * in the region that have different j-th bits. where j >= i.
 *
 * e.g:
 *       base=0x1B00000000
 *   len+base=0x1B00042000
 *
 *   ought to return 0x000007FFFF, which implies that every bit position
 *   with a zero in the mask remains unchanged in every address of the
 *   region.
 *
 * @param base Base address of the region
 * @param len  Size in octets of the region
 * @return Mask of moving bits at the bottom of all the region addresses
 */
static uint64_t __init_or_mask_compr pdx_region_mask(uint64_t base, uint64_t len)
{
    /*
     * We say a bit "moves" in a range if there exist 2 addresses in that
     * range that have that bit both set and cleared respectively. We want
     * to create a mask of _all_ moving bits in this range. We do this by
     * comparing the first and last addresses in the range, discarding the
     * bits that remain the same (this is logically an XOR operation). The
     * MSB of the resulting expression is the most significant moving bit
     * in the range. Then it's a matter of setting every bit in lower
     * positions in order to get the mask of moving bits.
     */
    return fill_mask(base ^ (base + len - 1));
}

/**
 * Creates the mask to start from when calculating non-compressible bits
 *
 * This function is intimately related to pdx_region_mask(), and together
 * they are meant to calculate the mask of non-compressible bits given the
 * current memory map.
 *
 * @param base_addr Address of the first maddr in the system
 * @return An integer of the form 2^n - 1
 */
static uint64_t __init pdx_init_mask(uint64_t base_addr)
{
    return fill_mask(max(base_addr,
                         /* Don't compress the low MAX_ORDER bits. */
                         (uint64_t)1 << (MAX_ORDER + PAGE_SHIFT)) - 1);
}

#endif /* !CONFIG_PDX_NONE */

#ifdef CONFIG_PDX_MASK_COMPRESSION

/*
 * Diagram to make sense of the following variables. The masks and shifts
 * are done on mfn values in order to convert to/from pdx:
 *
 *                      pfn_hole_mask
 *                      pfn_pdx_hole_shift (mask bitsize)
 *                      |
 *                 |---------|
 *                 |         |
 *                 V         V
 *         --------------------------
 *         |HHHHHHH|000000000|LLLLLL| <--- mfn
 *         --------------------------
 *         ^       ^         ^      ^
 *         |       |         |------|
 *         |       |             |
 *         |       |             pfn_pdx_bottom_mask
 *         |       |
 *         |-------|
 *             |
 *             pfn_top_mask
 *
 * ma_{top,va_bottom}_mask is simply a shifted pfn_{top,pdx_bottom}_mask,
 * where ma_top_mask has zeroes shifted in while ma_va_bottom_mask has
 * ones.
 */

/** Mask for the lower non-compressible bits of an mfn */
unsigned long __ro_after_init pfn_pdx_bottom_mask = ~0UL;

/** Mask for the lower non-compressible bits of an maddr or vaddr */
unsigned long __ro_after_init ma_va_bottom_mask = ~0UL;

/** Mask for the higher non-compressible bits of an mfn */
unsigned long __ro_after_init pfn_top_mask = 0;

/** Mask for the higher non-compressible bits of an maddr or vaddr */
unsigned long __ro_after_init ma_top_mask = 0;

/**
 * Mask for a pdx compression bit slice.
 *
 *  Invariant: valid(mfn) implies (mfn & pfn_hole_mask) == 0
 */
unsigned long __ro_after_init pfn_hole_mask = 0;

/** Number of bits of the "compressible" bit slice of an mfn */
unsigned int __ro_after_init pfn_pdx_hole_shift = 0;

bool pdx_is_region_compressible(paddr_t base, unsigned long npages)
{
    unsigned long pfn = paddr_to_pfn(base);

    /* Handle an empty region as the page at its base. */
    return !(pfn & pfn_hole_mask) &&
           !(pdx_region_mask(pfn, npages ?: 1) & ~pfn_pdx_bottom_mask);
}

bool __init pfn_pdx_compression_setup(paddr_t base)
{
    unsigned int i, j, bottom_shift = 0, hole_shift = 0;
    unsigned long mask = pdx_init_mask(base) >> PAGE_SHIFT;

    if ( !nr_ranges )
    {
        printk(XENLOG_DEBUG "PFN compression disabled%s\n",
               pdx_compress ? ": no ranges provided" : "");
        return false;
    }

    if ( nr_ranges > ARRAY_SIZE(ranges) )
    {
        printk(XENLOG_WARNING
               "Too many PFN ranges (%u > %zu), not attempting PFN compression\n",
               nr_ranges, ARRAY_SIZE(ranges));
        return false;
    }

    for ( i = 0; i < nr_ranges; i++ )
        mask |= ranges[i].base_pfn |
                pdx_region_mask(ranges[i].base_pfn, ranges[i].pages);

    /*
     * We skip the first MAX_ORDER bits, as we never want to compress them.
     * This guarantees that page-pointer arithmetic remains valid within
     * contiguous aligned ranges of 2^MAX_ORDER pages. Among others, our
     * buddy allocator relies on this assumption.
     *
     * If the logic changes here, we might have to update the ARM specific
     * init_pdx too.
     */
    for ( j = MAX_ORDER-1; ; )
    {
        i = find_next_zero_bit(&mask, BITS_PER_LONG, j + 1);
        if ( i >= BITS_PER_LONG )
            break;
        j = find_next_bit(&mask, BITS_PER_LONG, i + 1);
        if ( j >= BITS_PER_LONG )
            break;
        if ( j - i > hole_shift )
        {
            hole_shift = j - i;
            bottom_shift = i;
        }
    }
    if ( !hole_shift )
        return false;

    printk(KERN_INFO "PFN compression on bits %u...%u\n",
           bottom_shift, bottom_shift + hole_shift - 1);

    pfn_pdx_hole_shift  = hole_shift;
    pfn_pdx_bottom_mask = (1UL << bottom_shift) - 1;
    ma_va_bottom_mask   = (PAGE_SIZE << bottom_shift) - 1;
    pfn_hole_mask       = ((1UL << hole_shift) - 1) << bottom_shift;
    pfn_top_mask        = ~(pfn_pdx_bottom_mask | pfn_hole_mask);
    ma_top_mask         = pfn_top_mask << PAGE_SHIFT;

    return true;
}

void __init pfn_pdx_compression_reset(void)
{
    pfn_pdx_bottom_mask = ~0UL;
    ma_va_bottom_mask = ~0UL;
    pfn_top_mask = 0;
    ma_top_mask = 0;
    pfn_hole_mask = 0;
    pfn_pdx_hole_shift = 0;

    nr_ranges = 0;
}

#elif defined(CONFIG_PDX_OFFSET_COMPRESSION) /* CONFIG_PDX_MASK_COMPRESSION */

unsigned int __ro_after_init pfn_index_shift;
unsigned int __ro_after_init pdx_index_shift;
unsigned long __ro_after_init pdx_region_size = ~0UL;

unsigned long __ro_after_init pfn_pdx_lookup[CONFIG_PDX_NR_LOOKUP];
unsigned long __ro_after_init pdx_pfn_lookup[CONFIG_PDX_NR_LOOKUP];
unsigned long __ro_after_init pfn_bases[CONFIG_PDX_NR_LOOKUP];

bool pdx_is_region_compressible(paddr_t base, unsigned long npages)
{
    unsigned long pfn = PFN_DOWN(base);
    unsigned long pfn_base = pfn_bases[PFN_TBL_IDX(pfn)];
    /* Handle an empty region as the page at its base. */
    unsigned long last = pfn + (npages ?: 1) - 1;

    return pfn >= pfn_base &&
           last < pfn_base + pdx_region_size &&
           pfn_base == pfn_bases[PFN_TBL_IDX(last)];
}

static int __init cf_check cmp_node(const void *a, const void *b)
{
    const struct pfn_range *l = a, *r = b;

    if ( l->base_pfn > r->base_pfn )
        return 1;
    if ( l->base_pfn < r->base_pfn )
        return -1;

    return 0;
}

static void __init cf_check swp_node(void *a, void *b)
{
    struct pfn_range *l = a, *r = b;

    SWAP(*l, *r);
}

bool __init pfn_pdx_compression_setup(paddr_t base)
{
    unsigned long mask = PFN_DOWN(pdx_init_mask(base)), idx_mask = 0;
    unsigned long pages = 0;
    unsigned int i;

    if ( !nr_ranges )
    {
        printk(XENLOG_DEBUG "PFN compression disabled%s\n",
               pdx_compress ? ": no ranges provided" : "");
        return false;
    }

    if ( nr_ranges > ARRAY_SIZE(ranges) )
    {
        printk(XENLOG_WARNING
               "Too many PFN ranges (%u > %zu), not attempting PFN compression\n",
               nr_ranges, ARRAY_SIZE(ranges));
        return false;
    }

    /* Sort ranges by start address. */
    sort(ranges, nr_ranges, sizeof(*ranges), cmp_node, swp_node);

    for ( i = 0; i < nr_ranges; i++ )
    {
        unsigned long start = ranges[i].base_pfn;

        /*
         * Align range base to MAX_ORDER.  This is required so the PDX offset
         * for the bits below MAX_ORDER matches the MFN offset, and pages
         * greater than the minimal order can be used to populate the
         * directmap.
         */
        ranges[i].base_pfn = start & ~((1UL << MAX_ORDER) - 1);
        ranges[i].pages = start + ranges[i].pages - ranges[i].base_pfn;

        /*
         * Only merge overlapped regions now, leave adjacent regions separated.
         * They would be merged later if both use the same index into the
         * lookup table.
         */
        if ( !i ||
             ranges[i].base_pfn >=
             (ranges[i - 1].base_pfn + ranges[i - 1].pages) )
            continue;

        ranges[i - 1].pages = max(ranges[i - 1].pages,
                                  ranges[i].base_pfn + ranges[i].pages -
                                  ranges[i - 1].base_pfn);

        if ( i + 1 < nr_ranges )
            memmove(&ranges[i], &ranges[i + 1],
                    (nr_ranges - (i + 1)) * sizeof(ranges[0]));
        nr_ranges--;
        i--;
    }

    /*
     * Populate two masks: one with the non-equal bits of the different ranges,
     * another with the bits that change inside ranges.  Do this to calculate
     * the maximum PFN shift to use as the lookup table index.
     */
    for ( i = 0; i < nr_ranges; i++ )
    {
        mask |= pdx_region_mask(ranges[i].base_pfn, ranges[i].pages);
        for ( unsigned int j = i + 1; j < nr_ranges; j++ )
            idx_mask |= ranges[i].base_pfn ^ ranges[j].base_pfn;
    }
    /* Mask out the bits that change inside of ranges. */
    idx_mask &= ~mask;

    if ( !idx_mask )
        /* Single region case. */
        pfn_index_shift = flsl(mask);
    else if ( flsl(idx_mask) - ffsl(idx_mask) < CONFIG_PDX_OFFSET_TBL_ORDER )
        /* The changed mask fits in the table index width. */
        pfn_index_shift = ffsl(idx_mask) - 1;
    else
    {
        /* Changed mask is wider than array size, use most significant bits. */
        pfn_index_shift = flsl(idx_mask) - CONFIG_PDX_OFFSET_TBL_ORDER;
        printk(XENLOG_DEBUG
               "PFN compression table index truncated, requires order %u\n",
               flsl(idx_mask) - ffsl(idx_mask) + 1);
    }

    /*
     * Check correctness of the calculated values, plus merge ranges if they
     * use the same lookup table index.
     */
    for ( i = 0; i < nr_ranges; i++ )
    {
        /*
         * Ensure ranges [start, end] use the same offset table index.  Should
         * be guaranteed by the logic that calculates the pfn shift.
         */
        if ( PFN_TBL_IDX(ranges[i].base_pfn) !=
             PFN_TBL_IDX(ranges[i].base_pfn + ranges[i].pages - 1) )
        {
            printk(XENLOG_DEBUG "PFN compression is invalid, disabling\n");
            ASSERT_UNREACHABLE();
            pfn_pdx_compression_reset();
            return false;
        }

        if ( !i ||
             PFN_TBL_IDX(ranges[i - 1].base_pfn) !=
             PFN_TBL_IDX(ranges[i].base_pfn) )
            continue;

        /* Merge ranges with the same table index. */
        ranges[i - 1].pages = ranges[i].base_pfn + ranges[i].pages -
                              ranges[i - 1].base_pfn;
        if ( i + 1 < nr_ranges )
            memmove(&ranges[i], &ranges[i + 1],
                    (nr_ranges - (i + 1)) * sizeof(ranges[0]));
        nr_ranges--;
        i--;
    }

    /*
     * Find the maximum PFN range size after having merged ranges with same
     * index.  The rounded up region size will be the base for the PDX region
     * size and shift.
     */
    for ( i = 0; i < nr_ranges; i++ )
        pages = max(pages, ranges[i].pages);

    /* pdx_init_mask() already takes MAX_ORDER into account. */
    mask = PFN_DOWN(pdx_init_mask((paddr_t)pages << PAGE_SHIFT));
    pdx_index_shift = flsl(mask);

    /* Avoid compression if there's no gain. */
    if ( (mask + 1) * (nr_ranges - 1) >= ranges[nr_ranges - 1].base_pfn )
    {
        printk(XENLOG_DEBUG
               "PFN compression yields no space gain, disabling\n");
        pfn_pdx_compression_reset();
        return false;
    }

    /*
     * Set all entries in the bases table to ~0 to force both mfn_valid() and
     * pdx_is_region_compressible() to return false for non-handled pfns.
     */
    memset(pfn_bases, ~0, sizeof(pfn_bases));

    pdx_region_size = mask + 1;

    printk(XENLOG_INFO
           "PFN compression using lookup table shift %u and region size %#lx\n",
           pfn_index_shift, pdx_region_size);

    for ( i = 0; i < nr_ranges; i++ )
    {
        unsigned int idx = PFN_TBL_IDX(ranges[i].base_pfn);

        pfn_pdx_lookup[idx] = ranges[i].base_pfn - (mask + 1) * i;
        pdx_pfn_lookup[i] = pfn_pdx_lookup[idx];
        pfn_bases[idx] = ranges[i].base_pfn;

        printk(XENLOG_DEBUG
               " range %3u [%013lx, %013lx] PFN IDX %3u : %013lx\n",
               i, ranges[i].base_pfn, ranges[i].base_pfn + ranges[i].pages - 1,
               idx, pfn_pdx_lookup[idx]);
    }

    return true;
}

void __init pfn_pdx_compression_reset(void)
{
    memset(pfn_pdx_lookup, 0, sizeof(pfn_pdx_lookup));
    memset(pdx_pfn_lookup, 0, sizeof(pfn_pdx_lookup));
    memset(pfn_bases, 0, sizeof(pfn_bases));
    pfn_index_shift = 0;
    pdx_index_shift = 0;
    pdx_region_size = ~0UL;

    nr_ranges = 0;
}

#endif /* CONFIG_PDX_OFFSET_COMPRESSION */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
