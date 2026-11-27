/* SPDX-License-Identifier: GPL-2.0-only */
#include <xen/init.h>
#include <xen/mm.h>
#include <asm/system.h>
#include <asm/smp.h>
#include <asm/page.h>
#include <asm/gic.h>
#include <asm/flushtlb.h>

static void __init __maybe_unused build_assertions(void)
{
#ifdef CONFIG_MPU
    /*
     * Currently, SMP is not enabled on MPU based systems.
     */
    BUILD_BUG_ON(NR_CPUS > 1);
#endif
}

void arch_flush_tlb_mask(const cpumask_t *mask)
{
    /* No need to IPI other processors on ARM, the processor takes care of it. */
    flush_all_guests_tlb();
}

void smp_send_event_check_mask(const cpumask_t *mask)
{
    send_SGI_mask(mask, GIC_SGI_EVENT_CHECK);
}

void smp_send_call_function_mask(const cpumask_t *mask)
{
    cpumask_t target_mask;

    cpumask_andnot(&target_mask, mask, cpumask_of(smp_processor_id()));

    send_SGI_mask(&target_mask, GIC_SGI_CALL_FUNCTION);

    if ( cpumask_test_cpu(smp_processor_id(), mask) )
    {
        local_irq_disable();
        smp_call_function_interrupt();
        local_irq_enable();
    }
}

#ifdef CONFIG_CPU_ONLINE_OFFLINE
/*
 * We currently don't support SMT on ARM so we don't need any special logic for
 * CPU disabling
 */
bool arch_cpu_keep_online(unsigned int cpu)
{
    return true;
}
#endif

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
