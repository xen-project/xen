/* SPDX-License-Identifier: GPL-2.0-only */

#include <xen/acpi.h>
#include <xen/cpu-topology.h>
#include <xen/cpumask.h>
#include <xen/dt-cpu-topology.h>
#include <xen/init.h>
#include <xen/xvmalloc.h>

static void __init free_topology_table(void)
{
    unsigned int cpu;

    for ( cpu = 0; cpu < nr_cpu_ids; cpu++ )
    {
        free_cpumask_var(cpu_topology[cpu].thread_sibling);
        free_cpumask_var(cpu_topology[cpu].core_sibling);
        free_cpumask_var(cpu_topology[cpu].cluster_sibling);
    }

    XVFREE(cpu_topology);
}

void __init init_cpu_topology(void)
{
    unsigned int cpu;
    int ret;

    if ( num_possible_cpus() == 1 )
        return;

    cpu_topology = xvzalloc_array(struct cpu_topology, nr_cpu_ids);

    if ( cpu_topology )
    {
        for ( cpu = 0; cpu < nr_cpu_ids; cpu++ )
        {
            if ( !zalloc_cpumask_var(&cpu_topology[cpu].thread_sibling) ||
                 !zalloc_cpumask_var(&cpu_topology[cpu].core_sibling) ||
                 !zalloc_cpumask_var(&cpu_topology[cpu].cluster_sibling) )
            {
                free_topology_table();
                break;
            }
        }
    }

    if ( !cpu_topology )
    {
        printk(XENLOG_WARNING "CPU topology table allocation failed\n");
        return;
    }

    if ( acpi_disabled )
        ret = dt_init_cpu_topology();
    else
        ret = acpi_init_cpu_topology();

    /* Free the CPU topology table if initialization fails. */
    if ( ret != 0 )
    {
        free_topology_table();

        if ( (ret != -ENOENT) && (ret != -EOPNOTSUPP) )
            printk(XENLOG_WARNING
                   "Failed to initialize cpu topology (error %d)\n", ret);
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
