/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * IO related routines.
 *
 * Copyright (c) 2025 Cloud Software Group
 */
#ifndef XEN_IO_H
#define XEN_IO_H

#include <xen/bug.h>

#include <asm/io.h>

static inline unsigned long read_mmio(const volatile void __iomem *mem,
                                      unsigned int size)
{
    switch ( size )
    {
    case 1:
        return readb(mem);

    case 2:
        return readw(mem);

    case 4:
        return readl(mem);

#ifdef CONFIG_64BIT
    case 8:
        return readq(mem);
#endif

    default:
        ASSERT_UNREACHABLE();
        return ~0UL;
    }
}

static inline bool write_mmio(volatile void __iomem *mem, unsigned long data,
                              unsigned int size)
{
    switch ( size )
    {
    case 1:
        writeb(data, mem);
        break;

    case 2:
        writew(data, mem);
        break;

    case 4:
        writel(data, mem);
        break;

#ifdef CONFIG_64BIT
    case 8:
        writeq(data, mem);
        break;
#endif

    default:
        ASSERT_UNREACHABLE();
        return false;
    }

    return true;
}

/*
 * Copy a sequence of bytes between regular memory and a memory-like I/O
 * region, e.g. shared memory placed in RAM or SRAM mapped with device
 * attributes.
 *
 * The I/O region must behave like byte-addressable storage: it has to
 * accept 8-bit accesses at any byte address and naturally aligned 32-bit
 * accesses, with plain byte-storage semantics in both cases (no side
 * effects, no dependency on the access width). An implementation may use
 * any of these widths, but never wider ones. The helpers are therefore
 * not suitable for device registers with access-width requirements.
 *
 * Neither pointer needs to be aligned. The access widths issued on the
 * I/O side depend only on the alignment of the I/O pointer and on count,
 * never on the alignment of the regular memory pointer.
 *
 * Implementations are architecture-specific and may impose further
 * constraints; see the respective arch/<arch>/lib/memcpy-{from,to}io.c
 * for the exact access pattern.
 */
void memcpy_fromio(void *to, const volatile void __iomem *from,
                   size_t count);
void memcpy_toio(volatile void __iomem *to, const void *from,
                 size_t count);

#endif /* XEN_IO_H */
