/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef RISCV_REGS_H
#define RISCV_REGS_H

#ifndef __ASSEMBLER__

#include <xen/types.h>

#include <asm/processor.h>
#include <asm/riscv_encoding.h>

#define hyp_mode(r)     (0)

static inline bool guest_mode(const struct cpu_user_regs *r)
{
    return r->hstatus & HSTATUS_SPV;
}

#endif /* __ASSEMBLER__ */

#endif /* RISCV_REGS_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
