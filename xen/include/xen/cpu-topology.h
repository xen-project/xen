/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef XEN_CPU_TOPOLOGY_H
#define XEN_CPU_TOPOLOGY_H

#include <xen/cpumask.h>
#include <xen/percpu.h>

#include <asm/processor.h>
#include <asm/smp.h>

struct cpu_topology {
    cpumask_var_t thread_sibling;
    cpumask_var_t core_sibling;
    cpumask_var_t cluster_sibling;
    unsigned int phys_core_id;
    unsigned int phys_cluster_id;
    unsigned int phys_socket_id;
    unsigned int num_siblings;
};

extern struct cpu_topology *cpu_topology;

#ifdef CONFIG_GENERIC_CPU_TOPOLOGY

void init_cpu_topology(void);

#define cpu_to_core(cpu) (cpu_topology ? cpu_topology[cpu].phys_core_id : 0)
#define cpu_to_socket(cpu) (cpu_topology ? cpu_topology[cpu].phys_socket_id : 0)
#define cpu_nr_siblings(cpu) (cpu_topology ? cpu_topology[cpu].num_siblings : 1)

#else /* CONFIG_GENERIC_CPU_TOPOLOGY */

static inline void init_cpu_topology(void) {}

#ifndef cpu_to_core
#define cpu_to_core(cpu)   (0)
#endif

#ifndef cpu_to_socket
#define cpu_to_socket(cpu) (0)
#endif

#ifndef cpu_nr_siblings
#define cpu_nr_siblings(cpu) (1)
#endif

#endif /* CONFIG_GENERIC_CPU_TOPOLOGY */

#endif /* XEN_CPU_TOPOLOGY_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
