/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef XEN_CPU_TOPOLOGY_H
#define XEN_CPU_TOPOLOGY_H

#ifdef CONFIG_GENERIC_CPU_TOPOLOGY

#include <xen/cpumask.h>

struct cpu_topology {
    cpumask_var_t thread_sibling;
    cpumask_var_t core_sibling;
    cpumask_var_t cluster_sibling;
};

extern struct cpu_topology *cpu_topology;
void init_cpu_topology(void);

#else /* CONFIG_GENERIC_CPU_TOPOLOGY */

static inline void init_cpu_topology(void) {}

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
