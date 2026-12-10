/* SPDX-License-Identifier: GPL-2.0-only */

#include <xen/io.h>
#include <xen/unaligned.h>

/*
 * Arm implementation notes:
 * - Byte accesses are issued until the I/O pointer is 32-bit aligned and
 *   for the trailing count % 4 bytes; the aligned bulk uses 32-bit
 *   accesses. No wider accesses are issued.
 * - The access widths on the I/O side depend only on the alignment of the
 *   I/O pointer and on count. The regular memory side is accessed through
 *   put_unaligned_le32(), so its alignment has no influence on them.
 * - put_unaligned_le32() pairs with readl(), which is a little endian
 *   accessor, so the byte sequence is preserved on either CPU endianness.
 * - The I/O region must be mapped with device attributes; ordering is
 *   provided by the accessors themselves, no extra barriers are added.
 */

void memcpy_fromio(void *to, const volatile void __iomem *from,
                   size_t count)
{
    while ( count && !IS_ALIGNED((unsigned long)from, 4) )
    {
        *(uint8_t *)to = readb(from);
        from++;
        to++;
        count--;
    }

    while ( count >= 4 )
    {
        put_unaligned_le32(readl(from), to);
        from += 4;
        to += 4;
        count -= 4;
    }

    while ( count )
    {
        *(uint8_t *)to = readb(from);
        from++;
        to++;
        count--;
    }
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
