/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Derived from Linux kernel 7.0's $drivers/base/arch_topology.c
 * Parse cpu topology information.
 */

#include <xen/cpu-topology.h>
#include <xen/cpumask.h>
#include <xen/device_tree.h>
#include <xen/dt-cpu-topology.h>
#include <xen/errno.h>
#include <xen/init.h>

#define INVALID_TOPO_ID (~0U)

struct cpu_map {
    unsigned int thread_id;
    unsigned int core_id;
    unsigned int cluster_id;
    unsigned int socket_id;
};

static struct cpu_map __initdata cpu_map[NR_CPUS] = {
    [0 ... NR_CPUS - 1] = {
        .thread_id = INVALID_TOPO_ID,
        .core_id = INVALID_TOPO_ID,
        .cluster_id = INVALID_TOPO_ID,
        .socket_id = INVALID_TOPO_ID,
    },
};
static struct dt_device_node *__initdata dt_cpu_table[NR_CPUS];

static void __init setup_siblings_masks(unsigned int target_cpu)
{
    struct cpu_topology *target_topo = &cpu_topology[target_cpu];
    const struct cpu_map *target_map = &cpu_map[target_cpu];
    unsigned int cpu;

    /* Update cluster, core and thread sibling masks */
    for_each_possible_cpu(cpu)
    {
        struct cpu_topology *cpu_topo = &cpu_topology[cpu];
        const struct cpu_map *map = &cpu_map[cpu];

        if ( target_cpu > cpu )
            continue;

        if ( target_map->socket_id != map->socket_id )
            continue;

        cpumask_set_cpu(target_cpu, cpu_topo->core_sibling);
        cpumask_set_cpu(cpu, target_topo->core_sibling);

        if ( target_map->cluster_id != map->cluster_id )
            continue;

        cpumask_set_cpu(target_cpu, cpu_topo->cluster_sibling);
        cpumask_set_cpu(cpu, target_topo->cluster_sibling);

        if ( target_map->core_id != map->core_id )
            continue;

        cpumask_set_cpu(target_cpu, cpu_topo->thread_sibling);
        cpumask_set_cpu(cpu, target_topo->thread_sibling);
    }
}

static const struct dt_device_node *__init dt_find_child_node_by_name(
    const struct dt_device_node *dt,
    const char *name)
{
    const struct dt_device_node *np;

    dt_for_each_child_node(dt, np)
        if ( np->name && dt_node_name_is_equal(np, name) )
            return np;

    return NULL;
}

void __init map_cpu_to_dt_node(unsigned int cpu,
                               struct dt_device_node *cpu_node)
{
    if ( cpu < ARRAY_SIZE(dt_cpu_table) )
        dt_cpu_table[cpu] = cpu_node;
    else
        printk(XENLOG_WARNING
               "cpu %u exceeds the max cpus %zu\n",
               cpu, ARRAY_SIZE(dt_cpu_table));
}

static unsigned int __init cpu_node_to_id(
    const struct dt_device_node *cpu_node)
{
    unsigned int cpu;

    for_each_possible_cpu(cpu)
        if ( cpu_node == dt_cpu_table[cpu] )
            return cpu;

    return INVALID_TOPO_ID;
}

/*
 * This function returns the Xen cpu number of the DT node.
 */
static int __init get_cpu_for_node(
    const struct dt_device_node *dt_node, unsigned int *cpu)
{
    const struct dt_device_node *cpu_node =
        dt_parse_phandle(dt_node, "cpu", 0);

    if ( !cpu_node || !dt_device_type_is_equal(cpu_node, "cpu") )
    {
        *cpu = INVALID_TOPO_ID;
        return -EINVAL;
    }

    *cpu = cpu_node_to_id(cpu_node);

    return 0;
}

static bool __init is_cpu_map_empty(unsigned int cpu)
{
    return (cpu_map[cpu].socket_id == INVALID_TOPO_ID) &&
           (cpu_map[cpu].cluster_id == INVALID_TOPO_ID) &&
           (cpu_map[cpu].core_id == INVALID_TOPO_ID) &&
           (cpu_map[cpu].thread_id == INVALID_TOPO_ID);
}

static int __init parse_core(const struct dt_device_node *core,
                             unsigned int socket_id,
                             unsigned int cluster_id,
                             unsigned int core_id)
{
    bool leaf = true;
    unsigned int thread_id;
    unsigned int cpu;
    int ret;

    for ( thread_id = 0; ; thread_id++ )
    {
        const struct dt_device_node *thread;
        char name[20];

        snprintf(name, sizeof(name), "thread%u", thread_id);
        thread = dt_find_child_node_by_name(core, name);

        if ( !thread )
            break;

        leaf = false;
        ret = get_cpu_for_node(thread, &cpu);
        if ( ret )
        {
            printk(XENLOG_ERR
                   "%s: No CPU found for thread\n", dt_node_full_name(thread));
            return ret;
        }

        if ( cpu == INVALID_TOPO_ID )
        {
            /*
             * Ignore this CPU node definition as the corresponding physical
             * CPU is unavailable.
             */
            printk(XENLOG_INFO
                   "%s: CPU for thread is unavailable\n",
                   dt_node_full_name(thread));
            continue;
        }

        if ( !is_cpu_map_empty(cpu) )
        {
            printk(XENLOG_ERR
                   "Duplicate CPU definition for CPU%u\n", cpu);
            return -EINVAL;
        }

        cpu_map[cpu].socket_id = socket_id;
        cpu_map[cpu].cluster_id = cluster_id;
        cpu_map[cpu].core_id = core_id;
        cpu_map[cpu].thread_id = thread_id;
    }

    ret = get_cpu_for_node(core, &cpu);

    if ( cpu != INVALID_TOPO_ID )
    {
        if ( !leaf )
        {
            printk(XENLOG_ERR "%s: Core has both threads and CPU\n",
                   dt_node_full_name(core));
            return -EINVAL;
        }

        if ( !is_cpu_map_empty(cpu) )
        {
            printk(XENLOG_ERR "Duplicate CPU definition for CPU%u\n", cpu);
            return -EINVAL;
        }

        cpu_map[cpu].socket_id = socket_id;
        cpu_map[cpu].cluster_id = cluster_id;
        cpu_map[cpu].core_id = core_id;
        cpu_map[cpu].thread_id = 0;
    }
    else if ( leaf )
    {
        if ( ret )
        {
            printk(XENLOG_ERR
                   "%s: No CPU found for leaf core\n",
                   dt_node_full_name(core));
            return ret;
        }

        /*
         * Ignore this CPU node definition as the corresponding physical
         * CPU is unavailable.
         */
        printk(XENLOG_INFO
               "%s: CPU for leaf core is unavailable\n",
               dt_node_full_name(core));
    }

    return 0;
}

static int __init parse_cluster(const struct dt_device_node *cluster,
                                unsigned int socket_id,
                                unsigned int cluster_id)
{
    bool has_cores = false;
    int ret = 0;

    if ( dt_find_child_node_by_name(cluster, "cluster0") )
    {
        printk(XENLOG_ERR
               "Topology for clusters of clusters not yet supported\n");
        return -EINVAL;
    }

    for ( unsigned int core_id = 0; ; core_id++ )
    {
        const struct dt_device_node *core;
        char name[20];

        snprintf(name, sizeof(name), "core%u", core_id);
        core = dt_find_child_node_by_name(cluster, name);

        if ( !core )
            break;

        has_cores = true;

        ret = parse_core(core, socket_id, cluster_id, core_id);
        if ( ret != 0 )
            return ret;
    }

    if ( !has_cores )
        printk(XENLOG_WARNING "%s: empty cluster\n",
               dt_node_full_name(cluster));

    return ret;
}

static int __init parse_socket(const struct dt_device_node *socket,
                               unsigned int socket_id)
{
    bool has_cluster = false;
    int ret = 0;

    for ( unsigned int cluster_id = 0; ; cluster_id++ )
    {
        const struct dt_device_node *cluster;
        char name[20];

        snprintf(name, sizeof(name), "cluster%u", cluster_id);
        cluster = dt_find_child_node_by_name(socket, name);

        if ( !cluster )
            break;

        has_cluster = true;
        ret = parse_cluster(cluster, socket_id, cluster_id);
        if ( ret != 0 )
            return ret;
    }

    /*
     * If no cluster node is defined, assume the socket has
     * a single cluster.
     */
    if ( !has_cluster )
        ret = parse_cluster(socket, socket_id, 0);

    return ret;
}

static int __init parse_package(const struct dt_device_node *package)
{
    bool has_socket = false;
    int ret = 0;

    for ( unsigned int socket_id = 0; ; socket_id++ )
    {
        const struct dt_device_node *socket;
        char name[20];

        snprintf(name, sizeof(name), "socket%u", socket_id);
        socket = dt_find_child_node_by_name(package, name);

        if ( !socket )
            break;

        has_socket = true;
        ret = parse_socket(socket, socket_id);
        if ( ret != 0 )
            return ret;
    }

    /*
     * If no socket node is defined, assume all clusters reside under
     * a single socket.
     */
    if ( !has_socket )
        ret = parse_socket(package, 0);

    return ret;
}

static int __init parse_dt_topology(void)
{
    const struct dt_device_node *cpus;
    const struct dt_device_node *map;

    cpus = dt_find_node_by_path("/cpus");
    if ( !cpus )
        return -ENOENT;

    map = dt_find_child_node_by_name(cpus, "cpu-map");
    if ( !map )
        return -ENOENT;

    return parse_package(map);
}

static void __init setup_cpu_topology_ids(void)
{
    unsigned int cpu;
    unsigned int next_core_id = 0;
    unsigned int next_cluster_id = 0;
    unsigned int next_socket_id = 0;

    for_each_possible_cpu(cpu)
    {
        unsigned int first_cpu;
        struct cpu_topology *topo = &cpu_topology[cpu];

        first_cpu = cpumask_first(topo->thread_sibling);
        ASSERT(first_cpu < nr_cpu_ids);

        if ( first_cpu == cpu )
        {
            topo->phys_core_id = next_core_id;
            next_core_id++;
        }
        else
            topo->phys_core_id = cpu_topology[first_cpu].phys_core_id;

        first_cpu = cpumask_first(topo->cluster_sibling);
        ASSERT(first_cpu < nr_cpu_ids);

        if ( first_cpu == cpu )
        {
            topo->phys_cluster_id = next_cluster_id;
            next_cluster_id++;
        }
        else
            topo->phys_cluster_id = cpu_topology[first_cpu].phys_cluster_id;

        first_cpu = cpumask_first(topo->core_sibling);
        ASSERT(first_cpu < nr_cpu_ids);

        if ( first_cpu == cpu )
        {
            topo->phys_socket_id = next_socket_id;
            next_socket_id++;
        }
        else
            topo->phys_socket_id = cpu_topology[first_cpu].phys_socket_id;

        topo->num_siblings = cpumask_weight(topo->thread_sibling);
    }
}

static int __init verify_cpu_maps(void)
{
    unsigned int cpu;

    for_each_possible_cpu(cpu)
        if ( is_cpu_map_empty(cpu) )
        {
            printk(XENLOG_WARNING
                   "CPU%u is missing from DT cpu-map topology\n", cpu);
            return -EINVAL;
        }

    return 0;
}

int __init dt_init_cpu_topology(void)
{
    unsigned int cpu;
    int ret;

    ASSERT(cpu_topology);

    ret = parse_dt_topology();
    if ( ret != 0 )
        return ret;

    ret = verify_cpu_maps();
    if ( ret != 0 )
        return ret;

    for_each_possible_cpu(cpu)
        setup_siblings_masks(cpu);

    setup_cpu_topology_ids();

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
