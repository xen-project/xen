/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef XEN_DT_CPU_TOPOLOGY_H
#define XEN_DT_CPU_TOPOLOGY_H

struct dt_device_node;

#ifdef CONFIG_DT_CPU_TOPOLOGY

void map_cpu_to_dt_node(unsigned int cpu, struct dt_device_node *cpu_node);
int dt_init_cpu_topology(void);

#else /* CONFIG_DT_CPU_TOPOLOGY */

#include <xen/errno.h>

static inline void map_cpu_to_dt_node(unsigned int cpu,
                                      struct dt_device_node *cpu_node) {}
static inline int dt_init_cpu_topology(void)
{
    return -EOPNOTSUPP;
}

#endif /* CONFIG_DT_CPU_TOPOLOGY */

#endif /* XEN_DT_CPU_TOPOLOGY_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
