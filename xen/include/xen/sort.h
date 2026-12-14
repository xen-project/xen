#ifndef __XEN_SORT_H__
#define __XEN_SORT_H__

#include <xen/types.h>

/**
 * PARENT - given the offset of the child, find the offset of the parent.
 * @i: the offset of the heap element whose parent is sought.  Non-zero.
 * @lsbit: a precomputed 1-bit mask, equal to "size & -size"
 * @size: size of each element
 *
 * In terms of array indexes, the parent of element j = @i/@size is simply
 * (j-1)/2.  But when working in byte offsets, we can't use implicit
 * truncation of integer divides.
 *
 * Fortunately, we only need one bit of the quotient, not the full divide.
 * @size has a least significant bit.  That bit will be clear if @i is
 * an even multiple of @size, and set if it's an odd multiple.
 *
 * Logically, we're doing "if (i & lsbit) i -= size;", but since the
 * branch is unpredictable, it's done with a bit of clever branch-free
 * code instead.
 *
 * Note: This could be static inline if sort() wasn't extern inline.
 */
#define PARENT(i, lsbit, size) ({               \
            size_t _i = (i), _s = (size);       \
            _i -= _s;                           \
            _i -= _s & -(_i & (lsbit));         \
            _i /= 2;                            \
        })

/*
 * sort - sort an array of elements
 * @base: pointer to data to sort
 * @num: number of elements
 * @size: size of each element
 * @cmp: pointer to comparison function
 * @swap: pointer to swap function
 *
 * This function does a heapsort on the given array. You may provide a
 * swap function optimized to your element type.
 *
 * The comparison function must adhere to specific mathematical
 * properties to ensure correct and stable sorting:
 * - Antisymmetry: cmp(a, b) must return the opposite sign of cmp(b, a).
 * - Transitivity: if cmp(a, b) <= 0 and cmp(b, c) <= 0, then
 *   cmp(a, c) <= 0.
 *
 * Sorting time is O(n log n) both on average and worst-case. While
 * quicksort is slightly faster on average, it suffers from exploitable
 * O(n*n) worst-case behavior and extra memory requirements that make
 * it less suitable for kernel use.
 */
#ifndef SORT_IMPLEMENTATION
extern gnu_inline
#endif
void sort(void *base, size_t num, size_t size,
          int (*cmp)(const void *a, const void *b),
          void (*swap)(void *a, void *b))
{
    /* Pre-scale counters for performance. */
    size_t n = num * size, a = (num / 2) * size;
    const size_t lsbit = size & -size; /* Used to find parent */
    unsigned int shift = 0;

    if ( !a ) /* num < 2 || size == 0 */
        return;

    /*
     * Loop invariants:
     * 1. elements [a,n) satisfy the heap property (compare greater than
     *    all of their children),
     * 2. elements [n,num*size) are sorted, and
     * 3. a <= b <= c <= d <= n (whenever they are valid).
     */
    for ( ;; )
    {
        size_t b, c, d;

        if ( a )                 /* Building heap: sift down a */
            a -= size << shift;
        else if ( n > 3 * size ) /* Sorting: extract two largest elements */
        {
            n -= size;
            swap(base, base + n);
            shift = cmp(base + size, base + 2 * size) <= 0;
            a = size << shift;
            n -= size;
            swap(base + a, base + n);
        }
        else                     /* Sort complete */
            break;

        /*
         * Sift element at "a" down into heap.  This is the
         * "bottom-up" variant, which significantly reduces
         * calls to cmp(): we find the sift-down path all
         * the way to the leaves (one compare per level), then
         * backtrack to find where to insert the target element.
         *
         * Because elements tend to sift down close to the leaves,
         * this uses fewer compares than doing two per level
         * on the way down.  (A bit more than half as many on
         * average, 3/4 worst-case.)
         */
        for ( b = a; c = 2 * b + size, (d = c + size) < n; )
            b = cmp(base + c, base + d) > 0 ? c : d;
        if ( d == n )            /* Special case last leaf with no sibling */
            b = c;

        /* Now backtrack from "b" to the correct location for "a" */
        while ( b != a && cmp(base + a, base + b) >= 0 )
            b = PARENT(b, lsbit, size);
        c = b;                   /* Where "a" belongs */
        while ( b != a )         /* Shift it into place */
        {
            b = PARENT(b, lsbit, size);
            swap(base + b, base + c);
        }
    }

    n -= size;
    swap(base, base + n);
    if ( n == size * 2 && cmp(base, base + size) > 0 )
        swap(base, base + size);
}

#undef PARENT

#endif /* __XEN_SORT_H__ */
