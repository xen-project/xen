/* SPDX-License-Identifier: GPL-2.0-only */

#include <xen/acpi.h>
#include <xen/cpu-topology.h>
#include <xen/cpumask.h>
#include <xen/init.h>

/*
 * TODO: Populate the topology information by scanning the ACPI
 *       PPTT (Processor Properties Topology Table).
 */
int __init acpi_init_cpu_topology(void)
{
    unsigned int cpu;

    ASSERT(cpu_topology);

    /*
     * Generate temporary cpu topology information for now.
     * It assumes that the cpu doesn't have SMT and all CPUs
     * belong to the same socket.
     */
    for_each_possible_cpu(cpu)
    {
        struct cpu_topology *topo = &cpu_topology[cpu];

        topo->phys_core_id = cpu;
        topo->num_siblings = 1;

        cpumask_set_cpu(cpu, topo->thread_sibling);
        cpumask_copy(topo->core_sibling, &cpu_possible_map);
        cpumask_copy(topo->cluster_sibling, &cpu_possible_map);
    }

    return 0;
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
