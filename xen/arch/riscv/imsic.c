/* SPDX-License-Identifier: MIT */

/*
 * xen/arch/riscv/imsic.c
 *
 * RISC-V Incoming MSI Controller support
 *
 * (c) Microchip Technology Inc.
 * (c) Vates
 */

#include <xen/bitops.h>
#include <xen/const.h>
#include <xen/cpumask.h>
#include <xen/device_tree.h>
#include <xen/domain.h>
#include <xen/errno.h>
#include <xen/fdt-domain-build.h>
#include <xen/fdt-kernel.h>
#include <xen/init.h>
#include <xen/libfdt/libfdt.h>
#include <xen/macros.h>
#include <xen/sched.h>
#include <xen/smp.h>
#include <xen/spinlock.h>
#include <xen/xvmalloc.h>

#include <asm/imsic.h>

/*
 * Limits of the riscv,imsics DT properties, bounded by the width of the
 * matching field of the APLIC {s,m}msiaddrcfgh register as defined in AIA spec.
 */
#define IMSIC_MAX_GUEST_INDEX_BITS  7
#define IMSIC_MAX_GROUP_INDEX_BITS  7
#define IMSIC_MAX_GROUP_INDEX_SHIFT 55
#define IMSIC_MIN_GROUP_INDEX_SHIFT (IMSIC_MMIO_PAGE_SHIFT * 2)
#define IMSIC_MAX_HART_INDEX_BITS   15

#define IMSIC_HART_SIZE(guest_bits) (BIT(guest_bits, U) * IMSIC_MMIO_PAGE_SZ)

struct imsic_mmios {
    paddr_t base_addr;
    unsigned long size;
};

static struct imsic_config imsic_cfg = {
    .lock = SPIN_LOCK_UNLOCKED,
};

/*
 * Number of MSIs available to a guest. Determined by the host interrupt
 * controller, so it is identical for every domain -- hence a single global
 * rather than a per-domain value.
 */
static unsigned int __ro_after_init guest_num_msis;

#define GUEST_IMSIC_COMPATIBLE "riscv,imsics"

/*
 * Value is inspired by what QEMU is using for riscv,num-ids property for IMSIC
 * node.
 */
#define GUEST_IMSIC_MAX_MSIS 255U

#define IMSIC_DISABLE_EIDELIVERY    0
#define IMSIC_ENABLE_EIDELIVERY     1
#define IMSIC_DISABLE_EITHRESHOLD   1
#define IMSIC_ENABLE_EITHRESHOLD    0

#define imsic_csr_write(c, v)   \
do {                            \
    csr_write(CSR_SISELECT, c); \
    csr_write(CSR_SIREG, v);    \
} while (0)

#define imsic_csr_set(c, v)     \
do {                            \
    csr_write(CSR_SISELECT, c); \
    csr_set(CSR_SIREG, v);      \
} while (0)

#define imsic_csr_clear(c, v)   \
do {                            \
    csr_write(CSR_SISELECT, c); \
    csr_clear(CSR_SIREG, v);    \
} while (0)

unsigned int vcpu_guest_file_id(const struct vcpu *v)
{
    return ACCESS_ONCE(v->arch.vimsic_state->guest_file_id);
}

void __init imsic_ids_local_delivery(bool enable)
{
    if ( enable )
    {
        imsic_csr_write(IMSIC_EITHRESHOLD, IMSIC_ENABLE_EITHRESHOLD);
        imsic_csr_write(IMSIC_EIDELIVERY, IMSIC_ENABLE_EIDELIVERY);
    }
    else
    {
        imsic_csr_write(IMSIC_EITHRESHOLD, IMSIC_DISABLE_EITHRESHOLD);
        imsic_csr_write(IMSIC_EIDELIVERY, IMSIC_DISABLE_EIDELIVERY);
    }
}

static void imsic_local_eix_update(unsigned long base_id, unsigned long num_id,
                                   bool pend, bool val)
{
    unsigned long id = base_id, last_id = base_id + num_id;

    while ( id < last_id )
    {
        unsigned long isel, ireg;
        unsigned long start_id = id & (__riscv_xlen - 1);
        unsigned long chunk = __riscv_xlen - start_id;
        unsigned long count = min(last_id - id, chunk);

        isel = id / __riscv_xlen;
        isel *= __riscv_xlen / IMSIC_EIPx_BITS;
        isel += pend ? IMSIC_EIP0 : IMSIC_EIE0;

        ireg = GENMASK(start_id + count - 1, start_id);

        id += count;

        if ( val )
            imsic_csr_set(isel, ireg);
        else
            imsic_csr_clear(isel, ireg);
    }
}

void imsic_irq_enable(unsigned int irq)
{
    /*
     * The only caller of imsic_irq_enable() is aplic_irq_enable(), which
     * already runs with IRQs disabled. Therefore, there's no need to use
     * spin_lock_irqsave() in this function.
     *
     * This ASSERT is added as a safeguard: if imsic_irq_enable() is ever
     * called from a context where IRQs are not disabled,
     * spin_lock_irqsave() should be used instead of spin_lock().
     */
    ASSERT(!local_irq_is_enabled());

    spin_lock(&imsic_cfg.lock);
    /*
     * There is no irq - 1 here (look at aplic_set_irq_type()) because:
     * From the spec:
     *   When an interrupt file supports distinct interrupt identities,
     *   valid identity numbers are between 1 and inclusive. The identity
     *   numbers within this range are said to be implemented by the interrupt
     *   file; numbers outside this range are not implemented. The number zero
     *   is never a valid interrupt identity.
     *   ...
     *   Bit positions in a valid eiek register that don’t correspond to a
     *   supported interrupt identity (such as bit 0 of eie0) are read-only zeros.
     *
     * So in EIx registers interrupt i corresponds to bit i in comparison wiht
     * APLIC's sourcecfg which starts from 0.
     */
    imsic_local_eix_update(irq, 1, false, true);
    spin_unlock(&imsic_cfg.lock);
}

void imsic_irq_disable(unsigned int irq)
{
   /*
    * The only caller of imsic_irq_disable() is aplic_irq_disable(), which
    * already runs with IRQs disabled. Therefore, there's no need to use
    * spin_lock_irqsave() in this function.
    *
    * This ASSERT is added as a safeguard: if imsic_irq_disable() is ever
    * called from a context where IRQs are not disabled,
    * spin_lock_irqsave() should be used instead of spin_lock().
    */
    ASSERT(!local_irq_is_enabled());

    spin_lock(&imsic_cfg.lock);
    imsic_local_eix_update(irq, 1, false, false);
    spin_unlock(&imsic_cfg.lock);
}

/* Callers aren't intended to changed imsic_cfg so return const. */
const struct imsic_config *imsic_get_config(void)
{
    return &imsic_cfg;
}

static int __init imsic_get_parent_hartid(const struct dt_device_node *node,
                                          unsigned int index,
                                          unsigned long *hartid)
{
    int res;
    struct dt_phandle_args args;

    res = dt_parse_phandle_with_args(node, "interrupts-extended",
                                     "#interrupt-cells", index, &args);
    if ( !res )
        res = dt_processor_hartid(args.np->parent, hartid);

    return res;
}

/*
 * Parses IMSIC DT node.
 *
 * Returns 0 if initialization is successful, a negative value on failure,
 * or IRQ_M_EXT if the IMSIC node corresponds to a machine-mode IMSIC,
 * which should be ignored by the hypervisor.
 */
static int __init imsic_parse_node(const struct dt_device_node *node,
                            unsigned int *nr_parent_irqs,
                            unsigned int *nr_mmios)
{
    int rc;
    unsigned int tmp;
    paddr_t base_addr;
    uint32_t *irq_range;

    *nr_parent_irqs = dt_number_of_irq(node);
    if ( !*nr_parent_irqs )
        panic("%s: irq_num can't be 0. Check %s node\n", __func__,
              dt_node_full_name(node));

    irq_range = xvzalloc_array(uint32_t, *nr_parent_irqs * 2);
    if ( !irq_range )
        panic("%s: irq_range[] allocation failed\n", __func__);

    if ( (rc = dt_property_read_u32_array(node, "interrupts-extended",
                                          irq_range, *nr_parent_irqs * 2)) )
        panic("%s: unable to find interrupt-extended in %s node: %d\n",
              __func__, dt_node_full_name(node), rc);

    /* Check that interrupts-extended property is well-formed. */
    for ( unsigned int i = 2; i < (*nr_parent_irqs * 2); i += 2 )
    {
        if ( irq_range[i + 1] != irq_range[1] )
            panic("%s: mode[%u] != %u\n", __func__, i + 1, irq_range[1]);
    }

    if ( irq_range[1] == IRQ_M_EXT )
    {
        /* Machine mode imsic node, ignore it. */
        xvfree(irq_range);

        return IRQ_M_EXT;
    }

    xvfree(irq_range);

    /* Every shift done with values within these limits fits in a long. */
    BUILD_BUG_ON(IMSIC_MAX_GUEST_INDEX_BITS + IMSIC_MAX_HART_INDEX_BITS +
                 IMSIC_MMIO_PAGE_SHIFT >= BITS_PER_LONG);
    BUILD_BUG_ON(IMSIC_MAX_GROUP_INDEX_BITS + IMSIC_MAX_GROUP_INDEX_SHIFT >
                 BITS_PER_LONG);

    /* Find number of guest index bits */
    if ( !dt_property_read_u32(node, "riscv,guest-index-bits",
                               &imsic_cfg.guest_index_bits) )
        imsic_cfg.guest_index_bits = 0;

    if ( imsic_cfg.guest_index_bits > IMSIC_MAX_GUEST_INDEX_BITS )
    {
        printk(XENLOG_ERR "%s: guest index bits too big; max %d\n",
               dt_node_name(node), IMSIC_MAX_GUEST_INDEX_BITS);
        return -ENOENT;
    }

    /* Find number of HART index bits */
    if ( !dt_property_read_u32(node, "riscv,hart-index-bits",
                               &imsic_cfg.hart_index_bits) )
        /* Assume default value */
        imsic_cfg.hart_index_bits = fls(*nr_parent_irqs - 1);

    if ( imsic_cfg.hart_index_bits > IMSIC_MAX_HART_INDEX_BITS )
    {
        printk(XENLOG_ERR "%s: HART index bits too big; max %d\n",
               dt_node_name(node), IMSIC_MAX_HART_INDEX_BITS);
        return -ENOENT;
    }

    /* Find number of group index bits */
    if ( !dt_property_read_u32(node, "riscv,group-index-bits",
                               &imsic_cfg.group_index_bits) )
        imsic_cfg.group_index_bits = 0;

    if ( imsic_cfg.group_index_bits > IMSIC_MAX_GROUP_INDEX_BITS )
    {
        printk(XENLOG_ERR "%s: group index bits too big; max %d\n",
               dt_node_name(node), IMSIC_MAX_GROUP_INDEX_BITS);
        return -ENOENT;
    }

    /* Find first bit position of group index */
    if ( !dt_property_read_u32(node, "riscv,group-index-shift",
                               &imsic_cfg.group_index_shift) )
        imsic_cfg.group_index_shift = IMSIC_MIN_GROUP_INDEX_SHIFT;

    /* APLIC encodes the group shift as HHXS = E - 24, hence the minimum. */
    if ( imsic_cfg.group_index_shift < IMSIC_MIN_GROUP_INDEX_SHIFT ||
         imsic_cfg.group_index_shift > IMSIC_MAX_GROUP_INDEX_SHIFT )
    {
        printk(XENLOG_ERR
               "%s: group index shift out of range; should be in [%d, %d]\n",
               dt_node_name(node), IMSIC_MIN_GROUP_INDEX_SHIFT,
               IMSIC_MAX_GROUP_INDEX_SHIFT);
        return -ENOENT;
    }

    /*
     * With groups, the group index has to sit above the HART index: E >= k + D
     * in the terms of the AIA spec.
     */
    if ( imsic_cfg.group_index_bits &&
         imsic_cfg.group_index_shift < imsic_cfg.guest_index_bits +
                                       imsic_cfg.hart_index_bits +
                                       IMSIC_MMIO_PAGE_SHIFT )
    {
        printk(XENLOG_ERR "%s: group index shift overlaps HART index\n",
               dt_node_name(node));
        return -ENOENT;
    }

    /* Find number of interrupt identities */
    if ( !dt_property_read_u32(node, "riscv,num-ids", &imsic_cfg.nr_ids) )
    {
        printk(XENLOG_ERR "%s: number of interrupt identities not found\n",
               node->name);
        return -ENOENT;
    }

    if ( dt_property_read_u32(node, "riscv,num-guest-ids", &tmp) )
        guest_num_msis = min(GUEST_IMSIC_MAX_MSIS, tmp);
    else
        guest_num_msis = GUEST_IMSIC_MAX_MSIS;

    if ( (imsic_cfg.nr_ids < IMSIC_MIN_ID) ||
         (imsic_cfg.nr_ids > IMSIC_MAX_ID) )
    {
        printk(XENLOG_ERR "%s: invalid number of interrupt identities\n",
               node->name);
        return -ENOENT;
    }

    /* Compute base address */
    *nr_mmios = 0;
    rc = dt_device_get_address(node, *nr_mmios, &base_addr, NULL);
    if ( rc )
    {
        printk(XENLOG_ERR "%s: first MMIO resource not found: %d\n",
               dt_node_name(node), rc);
        return rc;
    }

    imsic_cfg.base_addr = base_addr;
    imsic_cfg.base_addr &= ~(BIT(imsic_cfg.guest_index_bits +
                                 imsic_cfg.hart_index_bits +
                                 IMSIC_MMIO_PAGE_SHIFT, UL) - 1);
    imsic_cfg.base_addr &= ~((BIT(imsic_cfg.group_index_bits, UL) - 1) <<
                             imsic_cfg.group_index_shift);

    /* Find number of MMIO register sets */
    do {
        ++*nr_mmios;
    } while ( !dt_device_get_address(node, *nr_mmios, &base_addr, NULL) );

    return 0;
}

int cf_check vcpu_imsic_init(struct vcpu *v)
{
    struct vimsic_state *imsic_state;

    /* Allocate IMSIC context */
    imsic_state = xvzalloc(struct vimsic_state);
    if ( !imsic_state )
        return -ENOMEM;

    /* Setup IMSIC context  */
    rwlock_init(&imsic_state->vsfile_lock);

    /*
     * xvzalloc() already cleared the context, so guest_file_id == 0, i.e. the
     * always-available s/w IMSIC VS-file. Only vsfile_cpu needs an explicit
     * initializer as its s/w VS-file value is CPU_NONE rather than 0.
     */
    imsic_state->vsfile_cpu = CPU_NONE;

    v->arch.vimsic_state = imsic_state;

    return 0;
}

void cf_check vcpu_imsic_deinit(struct vcpu *v)
{
    XVFREE(v->arch.vimsic_state);
}

/*
 * Initialize the imsic_cfg structure based on the IMSIC DT node.
 *
 * Returns 0 if initialization is successful, a negative value on failure,
 * or IRQ_M_EXT if the IMSIC node corresponds to a machine-mode IMSIC,
 * which should be ignored by the hypervisor.
 */
int __init imsic_init(const struct dt_device_node *node)
{
    int rc;
    unsigned long reloff, hartid, group_size, nr_slots = 0;
    unsigned int nr_parent_irqs, index, nr_handlers = 0;
    paddr_t base_addr;
    unsigned int nr_mmios;
    struct imsic_mmios *mmios;
    struct imsic_msi *msi = NULL;

    /* Parse IMSIC node */
    rc = imsic_parse_node(node, &nr_parent_irqs, &nr_mmios);
    /*
     * If machine mode imsic node => ignore it.
     * If rc < 0 => parsing of IMSIC DT node failed.
     */
    if ( (rc == IRQ_M_EXT) || (rc < 0) )
        return rc;

    /* Allocate MMIO resource array */
    mmios = xvzalloc_array(struct imsic_mmios, nr_mmios);
    if ( !mmios )
    {
        rc = -ENOMEM;
        goto imsic_init_err;
    }

    msi = xvzalloc_array(struct imsic_msi, nr_cpu_ids);
    if ( !msi )
    {
        rc = -ENOMEM;
        goto imsic_init_err;
    }

    /* Address space of one group: BIT(hart_index_bits) hart slots. */
    group_size = BIT(imsic_cfg.guest_index_bits +
                     imsic_cfg.hart_index_bits +
                     IMSIC_MMIO_PAGE_SHIFT, UL);

    /* Check MMIO register sets */
    for ( unsigned int i = 0; i < nr_mmios; i++ )
    {
        unsigned long offset;

        rc = dt_device_get_address(node, i, &mmios[i].base_addr,
                                   &mmios[i].size);
        if ( rc )
        {
            printk(XENLOG_ERR "%s: unable to parse MMIO regset %u\n",
                   node->name, i);
            goto imsic_init_err;
        }

        base_addr = mmios[i].base_addr;
        base_addr &= ~(group_size - 1);
        base_addr &= ~((BIT(imsic_cfg.group_index_bits, UL) - 1) <<
                       imsic_cfg.group_index_shift);
        if ( base_addr != imsic_cfg.base_addr )
        {
            rc = -EINVAL;
            printk(XENLOG_ERR "%s: address mismatch for regset %u\n",
                   node->name, i);
            goto imsic_init_err;
        }

        /* A register set must not run past the end of its group. */
        offset = mmios[i].base_addr & (group_size - 1);
        if ( mmios[i].size > group_size - offset )
        {
            rc = -EINVAL;
            printk(XENLOG_ERR
                   "%s: IMSIC MMIO regset %u (offset %#lx + size %#lx) exceeds group size %#lx\n",
                   node->name, i, offset, mmios[i].size, group_size);
            goto imsic_init_err;
        }

        /* The last slot may be cut short, see the lookup below. */
        nr_slots += DIV_ROUND_UP(mmios[i].size,
                                 IMSIC_HART_SIZE(imsic_cfg.guest_index_bits));
    }

    /*
     * Parent irq i is given hart slot i, counting slots across the register
     * sets in order. A slot with no hart behind it therefore shifts every
     * later irq one slot early, onto the previous hart's interrupt file.
     * Counting can't tell that from harmless unused slots at the end, hence
     * only a warning.
     */
    if ( nr_slots > nr_parent_irqs )
        printk(XENLOG_WARNING
               "%s: %lu hart slots in IMSIC MMIO regsets for %u parent irqs\n",
               node->name, nr_slots, nr_parent_irqs);

    /* Configure handlers for target CPUs */
    for ( unsigned int i = 0; i < nr_parent_irqs; i++ )
    {
        unsigned int cpu;

        rc = imsic_get_parent_hartid(node, i, &hartid);
        if ( rc )
        {
            printk(XENLOG_WARNING "%s: cpu ID for parent irq%u not found\n",
                   node->name, i);
            continue;
        }

        /*
         * hartid_to_cpuid() returns CPU_NONE for a hart Xen doesn't know, so
         * the range has to be checked before msi[] is indexed at all.
         */
        cpu = hartid_to_cpuid(hartid);
        if ( cpu >= nr_cpu_ids )
        {
            printk(XENLOG_WARNING
                   "%s: unsupported hart ID=%#lx for parent irq%u\n",
                   node->name, hartid, i);
            continue;
        }

        /*
         * If .base_addr is not 0, it indicates that the CPU has already been
         * found.
         * In this case, skip re-initialization to avoid duplicate setup.
         * Also, print a warning message to signal that the DTS should be
         * reviewed for possible duplication.
         */
        if ( msi[cpu].base_addr )
        {
            printk("%s: cpu%u is found twice in interrupts-extended prop\n",
                   node->name, cpu);
            continue;
        }

        /* Find MMIO location of MSI page */
        reloff = i * IMSIC_HART_SIZE(imsic_cfg.guest_index_bits);
        for ( index = 0; index < nr_mmios; index++ )
        {
            if ( reloff < mmios[index].size )
                break;

            /*
             * MMIO region size may not be aligned to
             * IMSIC_HART_SIZE(guest_index_bits) if
             * holes are present.
             */
            reloff -= ROUNDUP(mmios[index].size,
                              IMSIC_HART_SIZE(imsic_cfg.guest_index_bits));
        }

        if ( index == nr_mmios )
        {
            printk(XENLOG_WARNING "%s: MMIO not found for parent irq%u\n",
                   node->name, i);
            continue;
        }

        if ( !IS_ALIGNED(mmios[index].base_addr + reloff, IMSIC_MMIO_PAGE_SZ) )
        {
            printk(XENLOG_WARNING "%s: MMIO address %#lx is not aligned on a page\n",
                   node->name, mmios[index].base_addr + reloff);

            continue;
        }

        msi[cpu].base_addr = mmios[index].base_addr;
        msi[cpu].offset = reloff;

        nr_handlers++;
    }

    if ( !nr_handlers )
    {
        printk(XENLOG_ERR "%s: No CPU handlers found\n", node->name);
        rc = -ENODEV;
        goto imsic_init_err;
    }

    /* Enable local interrupt delivery */
    imsic_ids_local_delivery(true);

    imsic_cfg.msi = msi;

    xvfree(mmios);

    return 0;

 imsic_init_err:
    xvfree(mmios);
    xvfree(msi);

    return rc;
}

static int __init guest_imsic_make_reg_property(struct domain *d, void *fdt)
{
    paddr_t size = IMSIC_MMIO_PAGE_SZ * d->max_vcpus;
    __be32 regs[4] = {
        cpu_to_be32(GUEST_IMSIC_S_BASE >> 32),
        cpu_to_be32(GUEST_IMSIC_S_BASE),
        cpu_to_be32(size >> 32),
        cpu_to_be32(size),
    };

    return fdt_property(fdt, "reg", regs, sizeof(regs));
}

static int __init guest_imsic_set_interrupt_extended_prop(struct domain *d,
                                                          void *fdt)
{
    unsigned int cpu, pos = 0;
    __be32 *irq_ext;
    int res;

    irq_ext = xvzalloc_array(__be32, d->max_vcpus * 2);
    if ( !irq_ext )
        return -ENOMEM;

    for ( cpu = 0; cpu < d->max_vcpus; cpu++ )
    {
        char buf[64];
        uint32_t phandle;

        snprintf(buf, ARRAY_SIZE(buf), "/cpus/cpu@%u/interrupt-controller", cpu);
        phandle = fdt_get_phandle(fdt, fdt_path_offset(fdt, buf));

        if ( !phandle )
        {
            res = -ENODEV;
            goto out;
        }

        irq_ext[pos++] = cpu_to_be32(phandle);
        irq_ext[pos++] = cpu_to_be32(IRQ_S_EXT);
    }

    res = fdt_property(fdt, "interrupts-extended", irq_ext,
                       d->max_vcpus * 2 * sizeof(*irq_ext));

 out:
    xvfree(irq_ext);

    return res;
}

int __init vimsic_make_domu_dt_node(struct kernel_info *kinfo,
                                    unsigned int *phandle)
{
    int res;
    void *fdt = kinfo->fdt;
    char vimsic_name[32];
    unsigned int vimsic_phandle;

    res = snprintf(vimsic_name, ARRAY_SIZE(vimsic_name), "/soc/imsic@%lx",
                   GUEST_IMSIC_S_BASE);
    if ( res >= ARRAY_SIZE(vimsic_name) )
    {
        dprintk(XENLOG_DEBUG, "vimsic name is truncated\n");
        return -ENOBUFS;
    }

    res = fdt_begin_node(fdt, vimsic_name);
    if ( res )
        return res;

    res = fdt_property_string(fdt, "compatible", GUEST_IMSIC_COMPATIBLE);
    if ( res )
        return res;

    res = guest_imsic_make_reg_property(kinfo->bd.d, fdt);
    if ( res )
        return res;

    res = guest_imsic_set_interrupt_extended_prop(kinfo->bd.d, fdt);
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "riscv,num-ids", guest_num_msis);
    if ( res )
        return res;

    res = fdt_property(fdt, "msi-controller", NULL, 0);
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "#msi-cells", 0);
    if ( res )
        return res;

    res = fdt_property(fdt, "interrupt-controller", NULL, 0);
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "#interrupt-cells", 0);
    if ( res )
        return res;

    vimsic_phandle = alloc_phandle(kinfo);
    if ( !vimsic_phandle )
        return -EOVERFLOW;

    res = fdt_property_cell(fdt, "phandle", vimsic_phandle);
    if ( res )
        return res;

    if ( phandle )
        *phandle = vimsic_phandle;

    return fdt_end_node(fdt);
}
