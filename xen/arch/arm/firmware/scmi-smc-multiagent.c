/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * SCI SCMI multi-agent driver, using SMC shmem as transport.
 *
 * Oleksii Moisieiev <oleksii_moisieiev@epam.com>
 * Copyright (c) 2025 EPAM Systems
 */

#include <xen/acpi.h>

#include <xen/device_tree.h>
#include <xen/init.h>
#include <xen/iocap.h>
#include <xen/err.h>
#include <xen/libfdt/libfdt.h>
#include <xen/string.h>
#include <xen/param.h>
#include <xen/sched.h>
#include <xen/vmap.h>

#include <asm/firmware/sci.h>
#include <asm/io.h>
#include <asm/smccc.h>

#include "scmi-proto.h"
#include "scmi-shmem.h"

struct scmi_channel {
    uint32_t agent_id;
    uint32_t func_id;
    domid_t domain_id;
    paddr_t paddr;
    struct scmi_shared_mem __iomem *shmem;
    const struct dt_device_node *node;
    /* Set if domain_init granted the hardware domain access to the shmem. */
    bool hwdom_access;
    spinlock_t lock;
    struct list_head list;
};

struct scmi_data {
    struct list_head channel_list;
    spinlock_t channel_list_lock;
    uint32_t func_id;
    bool initialized;
    uint32_t shmem_phandle;
    uint32_t hyp_channel_agent_id;
    struct dt_device_node *dt_dev;
};

static struct scmi_data scmi_data;

static bool scmi_is_under_xen_sci(const struct dt_device_node *node)
{
    const struct dt_device_node *p;

    for ( p = node->parent; p; p = p->parent )
        if ( dt_device_is_compatible(p, "xen,sci") )
            return true;

    return false;
}

static int send_smc_message(struct scmi_channel *chan_info,
                            scmi_msg_header_t *hdr, void *data, int len)
{
    struct arm_smccc_res resp;
    int ret;

    ret = scmi_put_message(chan_info->shmem, hdr, data, len);
    if ( ret )
        return ret;

    resp = arm_smccc_1_1_smc(chan_info->func_id, 0, 0, 0, 0, 0, 0, 0);

    if ( resp.a0 )
    {
        /* The firmware did not take the message, so free the channel. */
        writel_relaxed(SCMI_SHMEM_CHAN_STAT_CHANNEL_FREE,
                       &chan_info->shmem->channel_status);

        if ( resp.a0 == (unsigned long)ARM_SMCCC_INVALID_PARAMETER )
            return -EINVAL;

        return -EOPNOTSUPP;
    }

    return 0;
}

static int do_smc_xfer(struct scmi_channel *chan_info, scmi_msg_header_t *hdr,
                       void *tx_data, int tx_size, void *rx_data, int rx_size)
{
    int ret = 0;

    ASSERT(chan_info && chan_info->shmem);

    if ( !hdr )
        return -EINVAL;

    spin_lock(&chan_info->lock);

    printk(XENLOG_DEBUG
           "scmi: agent_id = %d msg_id = %x type = %d, proto = %x\n",
           chan_info->agent_id, hdr->id, hdr->type, hdr->protocol);

    ret = send_smc_message(chan_info, hdr, tx_data, tx_size);
    if ( ret )
        goto cleanup;

    ret = scmi_get_message(chan_info->shmem, hdr, rx_data, rx_size);

    printk(XENLOG_DEBUG
           "scmi: get smc response agent_id = %d msg_id = %x "
           "proto = %x res=%d\n",
           chan_info->agent_id, hdr->id, hdr->protocol, ret);

cleanup:
    spin_unlock(&chan_info->lock);

    return ret;
}

static struct scmi_channel *get_channel_by_id(uint32_t agent_id)
{
    struct scmi_channel *curr;
    bool found = false;

    spin_lock(&scmi_data.channel_list_lock);
    list_for_each_entry(curr, &scmi_data.channel_list, list)
    {
        if ( curr->agent_id == agent_id )
        {
            found = true;
            break;
        }
    }

    spin_unlock(&scmi_data.channel_list_lock);
    if ( found )
        return curr;

    return NULL;
}

static struct scmi_channel *acquire_scmi_channel(struct domain *d,
                                                 uint32_t agent_id)
{
    struct scmi_channel *curr;
    struct scmi_channel *ret = ERR_PTR(-ENOENT);

    spin_lock(&scmi_data.channel_list_lock);
    list_for_each_entry(curr, &scmi_data.channel_list, list)
    {
        if ( curr->agent_id == agent_id )
        {
            if ( curr->domain_id != DOMID_INVALID )
            {
                ret = ERR_PTR(-EEXIST);
                break;
            }

            curr->domain_id = d->domain_id;
            ret = curr;
            break;
        }
    }

    spin_unlock(&scmi_data.channel_list_lock);

    return ret;
}

static unsigned long scmi_shmem_first_pfn(const struct scmi_channel *channel)
{
    return paddr_to_pfn(channel->paddr);
}

static unsigned long scmi_shmem_last_pfn(const struct scmi_channel *channel)
{
    return paddr_to_pfn(channel->paddr + SCMI_SHMEM_MAPPED_SIZE - 1);
}

static void relinquish_scmi_channel(struct scmi_channel *channel)
{
    ASSERT(channel != NULL);

    spin_lock(&scmi_data.channel_list_lock);
    channel->domain_id = DOMID_INVALID;
    spin_unlock(&scmi_data.channel_list_lock);
}

static int map_channel_memory(struct scmi_channel *channel)
{
    ASSERT(channel && channel->paddr);
    channel->shmem = ioremap_nocache(channel->paddr, SCMI_SHMEM_MAPPED_SIZE);
    if ( !channel->shmem )
        return -ENOMEM;

    writel_relaxed(SCMI_SHMEM_CHAN_STAT_CHANNEL_FREE,
                   &channel->shmem->channel_status);
    printk(XENLOG_DEBUG "scmi: Got shmem %"PRIpaddr" after vmap %p\n",
           channel->paddr, channel->shmem);

    return 0;
}

static void unmap_channel_memory(struct scmi_channel *channel)
{
    ASSERT(channel);

    if ( !channel->shmem )
        return;

    iounmap(channel->shmem);
    channel->shmem = NULL;
}

static struct scmi_channel *
smc_create_channel(uint32_t agent_id, uint32_t func_id, paddr_t addr,
                    const struct dt_device_node *node)
{
    struct scmi_channel *channel, *curr;

    spin_lock(&scmi_data.channel_list_lock);

    /* Check if channel already exists while holding the lock */
    list_for_each_entry(curr, &scmi_data.channel_list, list)
    {
        if ( curr->agent_id == agent_id )
        {
            spin_unlock(&scmi_data.channel_list_lock);
            return ERR_PTR(-EEXIST);
        }
    }

    channel = xmalloc(struct scmi_channel);
    if ( !channel )
    {
        spin_unlock(&scmi_data.channel_list_lock);
        return ERR_PTR(-ENOMEM);
    }

    spin_lock_init(&channel->lock);
    channel->agent_id = agent_id;
    channel->func_id = func_id;
    channel->domain_id = DOMID_INVALID;
    channel->shmem = NULL;
    channel->paddr = addr;
    channel->node = node;
    channel->hwdom_access = false;
    list_add_tail(&channel->list, &scmi_data.channel_list);

    spin_unlock(&scmi_data.channel_list_lock);
    return channel;
}

/*
 * Channels must not share a doorbell or shared memory. Addresses are aligned
 * to SCMI_SHMEM_MAPPED_SIZE, which is the size Xen maps, so comparing them
 * is enough.
 */
static int __init scmi_check_channel_unique(uint32_t func_id, paddr_t paddr)
{
    const struct scmi_channel *curr;
    int ret = 0;

    spin_lock(&scmi_data.channel_list_lock);
    list_for_each_entry(curr, &scmi_data.channel_list, list)
    {
        if ( curr->func_id == func_id || curr->paddr == paddr )
        {
            ret = -EINVAL;
            break;
        }
    }
    spin_unlock(&scmi_data.channel_list_lock);

    return ret;
}

static int __init scmi_get_agent_id(const struct dt_device_node *node,
                                   const char *property, uint8_t *agent_id)
{
    const struct dt_device_node *agent;
    const struct scmi_channel *channel;
    uint32_t phandle;
    int ret;

    ret = dt_property_read_variable_u32_array(node, property, &phandle, 1, 1);
    if ( ret < 0 )
        return ret;

    if ( !phandle || phandle == UINT32_MAX )
        return -EINVAL;

    if ( !scmi_data.initialized )
        return -ENODEV;

    agent = dt_find_node_by_phandle(phandle);
    if ( !agent )
        return -EINVAL;

    /* The channel list is immutable after probe; called only during boot. */
    list_for_each_entry(channel, &scmi_data.channel_list, list)
    {
        if ( channel->node == agent && channel->domain_id != DOMID_XEN )
        {
            *agent_id = channel->agent_id;
            return 0;
        }
    }

    /* Reject disabled agents and nodes outside the registered agents node. */
    return -EINVAL;
}

static void __init free_channel_list(void)
{
    struct scmi_channel *curr, *_curr;
    /*
     * Called only on the __init error path, before any runtime users exist,
     * so no other thread is iterating channel_list. Keep the lock for the
     * whole drain for clarity and to avoid misleading readers about possible
     * concurrent access.
     */
    spin_lock(&scmi_data.channel_list_lock);
    list_for_each_entry_safe(curr, _curr, &scmi_data.channel_list, list)
    {
        list_del(&curr->list);
        xfree(curr);
    }
    spin_unlock(&scmi_data.channel_list_lock);
}

static int __init
scmi_dt_read_channel_addr(struct dt_device_node *scmi_node, uint64_t *addr,
                          uint64_t *size)
{
    struct dt_device_node *shmem_node;
    uint32_t phandle;
    int ret;

    ret = dt_property_read_variable_u32_array(scmi_node, "shmem", &phandle,
                                              1, 1);
    if ( ret < 0 )
        return ret;

    shmem_node = dt_find_node_by_phandle(phandle);
    if ( !shmem_node ||
         !dt_device_is_compatible(shmem_node, "arm,scmi-shmem") )
        return -EINVAL;

    ret = dt_device_get_address(shmem_node, 0, addr, size);
    if ( ret )
        return ret;

    if ( !*size || !IS_ALIGNED(*size, SCMI_SHMEM_MAPPED_SIZE) ||
         !IS_ALIGNED(*addr, SCMI_SHMEM_MAPPED_SIZE) )
    {
        printk(XENLOG_ERR "scmi: invalid shmem range for %s\n",
               scmi_node->full_name);
        return -EINVAL;
    }

    return 0;
}

/*
 * Handle Dom0 SCMI specific DT nodes
 *
 * Make a decision on copying SCMI specific nodes into Dom0 device tree.
 * For SCMI multi-agent case:
 * - shmem nodes and the /firmware/scmi node are copied unmodified if
 *   SCMI is enabled for Dom0, and skipped otherwise
 */
static bool __init scmi_dt_handle_node(struct domain *d,
                                      struct dt_device_node *node)
{
    static const struct dt_device_match shmem_matches[] __initconst = {
        DT_MATCH_COMPATIBLE("arm,scmi-shmem"),
        { /* sentinel */ },
    };
    static const struct dt_device_match scmi_matches[] __initconst = {
        DT_MATCH_PATH("/firmware/scmi"),
        { /* sentinel */ },
    };

    if ( !scmi_data.initialized )
        return false;

    /* skip scmi shmem node for dom0 if scmi not enabled */
    if ( dt_match_node(shmem_matches, node) && !sci_domain_is_enabled(d) )
    {
        dt_dprintk("  Skip scmi shmem node\n");
        return true;
    }

    /* drop scmi if not enabled */
    if ( dt_match_node(scmi_matches, node) && !sci_domain_is_enabled(d) )
    {
        dt_dprintk("  Skip scmi node\n");
        return true;
    }

    return false;
}

static int scmi_assign_device(uint32_t agent_id, uint32_t device_id,
                              uint32_t flags)
{
    struct scmi_msg_base_set_device_permissions_a2p tx;
    struct scmi_channel *channel;
    scmi_msg_header_t hdr;

    channel = get_channel_by_id(scmi_data.hyp_channel_agent_id);
    if ( !channel )
        return -EINVAL;

    hdr.id = SCMI_BASE_SET_DEVICE_PERMISSIONS;
    hdr.type = 0;
    hdr.protocol = SCMI_BASE_PROTOCOL;

    tx.agent_id = agent_id;
    tx.device_id = device_id;
    tx.flags = flags;

    return do_smc_xfer(channel, &hdr, &tx, sizeof(tx), NULL, 0);
}

/* Allow or deny @d access to the SCMI device of @ac_spec. */
static int scmi_dt_set_device_access(struct domain *d,
                                     struct dt_phandle_args *ac_spec,
                                     uint32_t flags)
{
    struct scmi_channel *agent_channel;
    uint32_t scmi_device_id;
    int ret;

    if ( !d->arch.sci_data )
        return 0;

    /* The access-controllers is specified for DT dev, but it's not a SCMI */
    if ( !scmi_data.dt_dev ||
         !dt_node_path_is_equal(ac_spec->np, scmi_data.dt_dev->full_name) )
        return 0;

    if ( ac_spec->args_count != 1 )
    {
        printk(XENLOG_ERR
               "scmi: %pd: expected 1 access-controllers cell, got %u\n",
               d, ac_spec->args_count);
        return -EINVAL;
    }

    scmi_device_id = ac_spec->args[0];
    agent_channel = d->arch.sci_data;

    spin_lock(&agent_channel->lock);

    ret = scmi_assign_device(agent_channel->agent_id, scmi_device_id, flags);
    if ( ret )
    {
        printk(XENLOG_ERR
               "scmi: could not %s dev for %pd agent:%d dev_id:%u (%d)\n",
               flags ? "assign" : "deassign", d, agent_channel->agent_id,
               scmi_device_id, ret);
    }

    spin_unlock(&agent_channel->lock);
    return ret;
}

static int scmi_dt_assign_device(struct domain *d,
                                 struct dt_phandle_args *ac_spec)
{
    return scmi_dt_set_device_access(d, ac_spec,
                                     SCMI_BASE_DEVICE_ACCESS_ALLOW);
}

static int scmi_dt_deassign_device(struct domain *d,
                                   struct dt_phandle_args *ac_spec)
{
    return scmi_dt_set_device_access(d, ac_spec, SCMI_BASE_DEVICE_ACCESS_DENY);
}

static int collect_agent_id(struct scmi_channel *agent_channel)
{
    int ret;
    scmi_msg_header_t hdr;
    struct scmi_msg_base_discover_agent_p2a da_rx;
    struct scmi_msg_base_discover_agent_a2p da_tx;

    ret = map_channel_memory(agent_channel);
    if ( ret )
        return ret;

    hdr.id = SCMI_BASE_DISCOVER_AGENT;
    hdr.type = 0;
    hdr.protocol = SCMI_BASE_PROTOCOL;

    da_tx.agent_id = agent_channel->agent_id;

    ret = do_smc_xfer(agent_channel, &hdr, &da_tx, sizeof(da_tx),
                      &da_rx, sizeof(da_rx));
    if ( agent_channel->domain_id != DOMID_XEN )
        unmap_channel_memory(agent_channel);
    if ( ret )
        return ret;

    if ( da_rx.agent_id > SCMI_MAX_AGENT_ID )
        return -EINVAL;

    printk(XENLOG_DEBUG "id=0x%x name=%.*s\n", da_rx.agent_id,
           (int)sizeof(da_rx.name), da_rx.name);
    agent_channel->agent_id = da_rx.agent_id;
    return 0;
}

static int __init collect_agents(struct dt_device_node *scmi_node)
{
    struct dt_device_node *agents, *node;
    unsigned int count = 0;

    /* Use the configuration containing this management channel. */
    for ( agents = scmi_node->parent; agents; agents = agents->parent )
        if ( dt_device_is_compatible(agents, "xen,sci") )
            break;

    ASSERT(agents);

    dt_for_each_child_node(agents, node)
        if ( dt_node_name_is_equal(node, "agents") )
            break;

    if ( !node )
    {
        printk(XENLOG_ERR "scmi: missing agents node\n");
        return -EINVAL;
    }
    agents = node;

    if ( dt_child_n_addr_cells(agents) != 1 ||
         dt_child_n_size_cells(agents) != 0 )
        return -EINVAL;

    dt_for_each_child_node(agents, node)
    {
        struct scmi_channel agent = {
            .agent_id = SCMI_BASE_AGENT_ID_OWN,
            .domain_id = DOMID_INVALID,
        };
        struct scmi_channel *channel;
        bool discover;
        uint32_t len;
        uint64_t addr, size;
        int ret;

        if ( !dt_device_is_compatible(node, "xen,scmi-agent") ||
             !dt_device_is_available(node) )
            continue;

        discover = !dt_find_property(node, "reg", &len);
        if ( !discover )
        {
            if ( len != sizeof(uint32_t) ||
                 !dt_property_read_u32(node, "reg", &agent.agent_id) )
                return -EINVAL;
        }

        if ( !dt_property_read_u32(node, "arm,smc-id", &agent.func_id) )
            return -EINVAL;

        ret = scmi_dt_read_channel_addr(node, &addr, &size);
        if ( ret )
            return ret;
        agent.paddr = addr;

        /* Check before discovery, which writes the shmem and sends an SMC. */
        ret = scmi_check_channel_unique(agent.func_id, agent.paddr);
        if ( ret )
        {
            printk(XENLOG_ERR "scmi: %s shares its doorbell or shmem\n",
                   node->full_name);
            return ret;
        }

        if ( discover )
        {
            /* Resolve the ID before inserting it into the channel list. */
            spin_lock_init(&agent.lock);
            ret = collect_agent_id(&agent);
            if ( ret )
                return ret;
        }

        /*
         * UINT8_MAX is reserved as invalid in guest configuration. ID 0 is
         * accepted: SCMI reserves it for the platform, but the TF-A scmi-msg
         * server numbers agents by channel from 0 and gives ID 0 to an OSPM
         * channel, such as the one used by Dom0.
         */
        if ( agent.agent_id >= UINT8_MAX )
        {
            printk(XENLOG_ERR "scmi: invalid agent ID %u for %s\n",
                   agent.agent_id, node->full_name);
            return -EINVAL;
        }

        channel = smc_create_channel(agent.agent_id, agent.func_id,
                                     agent.paddr, node);
        if ( IS_ERR(channel) )
        {
            printk(XENLOG_ERR "scmi: Could not create channel for %s: %ld\n",
                   node->full_name, PTR_ERR(channel));
            return PTR_ERR(channel);
        }

        count++;
        printk(XENLOG_DEBUG "scmi: Agent %u SMC %X addr %"PRIpaddr"\n",
               channel->agent_id, channel->func_id, channel->paddr);
    }

    return count ? 0 : -EINVAL;
}

static int scmi_domain_init(struct domain *d,
                            struct xen_domctl_createdomain *config)
{
    struct scmi_channel *channel;
    int ret;

    if ( !scmi_data.initialized )
        return 0;

    /*
     * SCMI support is configured via:
     * - For dom0: xen,dom0-sci-agent phandle under the xen,sci node
     * - For dom0less: xen,sci-agent phandle in the domain node
     * The config->arch.arm_sci_type and config->arch.arm_sci_agent_id
     * are already set by domain_build.c or dom0less-build.c
     */

    if ( config->arch.arm_sci_type == XEN_DOMCTL_CONFIG_ARM_SCI_NONE )
        return 0;

    channel = acquire_scmi_channel(d, config->arch.arm_sci_agent_id);
    if ( IS_ERR(channel) )
    {
        printk(XENLOG_ERR
               "scmi: Failed to acquire SCMI channel for agent_id %u: %ld\n",
               config->arch.arm_sci_agent_id, PTR_ERR(channel));
        return PTR_ERR(channel);
    }

    printk(XENLOG_INFO
           "scmi: Acquire channel id = 0x%x, domain = %pd "
           "paddr = 0x%"PRIpaddr"\n",
           channel->agent_id, d, channel->paddr);

    /*
     * Dom0 (if present) needs to have an access to the guest memory range
     * to satisfy iomem_access_permitted() check in XEN_DOMCTL_iomem_permission
     * domctl. Only access granted here is revoked on domain destruction.
     */
    if ( hardware_domain && !is_hardware_domain(d) &&
         !iomem_access_permitted(hardware_domain, scmi_shmem_first_pfn(channel),
                                 scmi_shmem_last_pfn(channel)) )
    {
        ret = iomem_permit_access(hardware_domain,
                                  scmi_shmem_first_pfn(channel),
                                  scmi_shmem_last_pfn(channel));
        if ( ret )
            goto error;

        channel->hwdom_access = true;
    }

    d->arch.sci_data = channel;
    d->arch.sci_enabled = true;

    return 0;

error:
    relinquish_scmi_channel(channel);
    return ret;
}

static int scmi_domain_sanitise_config(
    const struct xen_domctl_createdomain *config)
{
    if ( config->arch.arm_sci_type != XEN_DOMCTL_CONFIG_ARM_SCI_NONE &&
         config->arch.arm_sci_type != XEN_DOMCTL_CONFIG_ARM_SCI_SCMI_SMC_MA )
    {
        dprintk(XENLOG_INFO, "scmi: Unsupported ARM_SCI type\n");
        return -EINVAL;
    }

    return 0;
}

static int scmi_relinquish_resources(struct domain *d)
{
    int ret;
    struct scmi_channel *channel, *agent_channel;
    scmi_msg_header_t hdr;
    struct scmi_msg_base_reset_agent_cfg_a2p tx;

    if ( !d->arch.sci_data )
        return 0;

    agent_channel = d->arch.sci_data;

    spin_lock(&agent_channel->lock);
    tx.agent_id = agent_channel->agent_id;
    spin_unlock(&agent_channel->lock);

    ret = -ENOENT;
    channel = get_channel_by_id(scmi_data.hyp_channel_agent_id);
    if ( channel )
    {
        hdr.id = SCMI_BASE_RESET_AGENT_CONFIGURATION;
        hdr.type = 0;
        hdr.protocol = SCMI_BASE_PROTOCOL;

        tx.flags = SCMI_BASE_AGENT_PERMISSIONS_RESET;

        ret = do_smc_xfer(channel, &hdr, &tx, sizeof(tx), NULL, 0);
    }

    /*
     * Do not fail: domain_kill() would retry and hit the same error on
     * every attempt, so the domain could never be destroyed.
     */
    if ( ret )
        printk(XENLOG_WARNING
               "scmi: WARNING: cannot reset agent %u for %pd (%d).\n"
               XENLOG_WARNING
               "scmi: Devices may remain active and agent permissions may "
               "persist; reusing this agent may be unsafe.\n",
               agent_channel->agent_id, d, ret);

    return 0;
}

static void scmi_domain_destroy(struct domain *d)
{
    struct scmi_channel *channel;

    if ( !d->arch.sci_data )
        return;

    channel = d->arch.sci_data;
    spin_lock(&channel->lock);

    if ( channel->hwdom_access )
    {
        int ret = -ENODEV;

        if ( hardware_domain )
            ret = iomem_deny_access(hardware_domain,
                                    scmi_shmem_first_pfn(channel),
                                    scmi_shmem_last_pfn(channel));
        if ( ret )
            printk(XENLOG_WARNING
                   "scmi: cannot revoke hwdom access to %pd shmem (%d)\n",
                   d, ret);

        channel->hwdom_access = false;
    }

    relinquish_scmi_channel(channel);
    printk(XENLOG_DEBUG "scmi: Free %pd\n", d);

    d->arch.sci_data = NULL;
    d->arch.sci_enabled = false;

    spin_unlock(&channel->lock);
}

static bool scmi_handle_call(struct cpu_user_regs *regs)
{
    uint32_t fid = (uint32_t)get_user_reg(regs, 0);
    struct scmi_channel *agent_channel;
    struct domain *d = current->domain;
    bool res = false;

    if ( (!sci_domain_is_enabled(d)) || (!d->arch.sci_data) )
        return false;

    agent_channel = d->arch.sci_data;
    spin_lock(&agent_channel->lock);

    if ( agent_channel->func_id != fid )
    {
        res = false;
        goto unlock;
    }

    arm_smccc_guest_smc(regs);
    res = true;
unlock:
    spin_unlock(&agent_channel->lock);

    return res;
}

static const struct sci_mediator_ops scmi_ops = {
    .domain_init = scmi_domain_init,
    .domain_destroy = scmi_domain_destroy,
    .relinquish_resources = scmi_relinquish_resources,
    .handle_call = scmi_handle_call,
    .dom0_dt_handle_node = scmi_dt_handle_node,
    .domain_sanitise_config = scmi_domain_sanitise_config,
    .assign_dt_device = scmi_dt_assign_device,
    .deassign_dt_device = scmi_dt_deassign_device,
    .get_agent_id = scmi_get_agent_id,
};

static int __init scmi_check_smccc_ver(void)
{
    if ( smccc_ver < ARM_SMCCC_VERSION_1_1 )
    {
        printk(XENLOG_WARNING
               "scmi: No SMCCC 1.1 support, SCMI calls forwarding disabled\n");
        return -ENOSYS;
    }

    return 0;
}

static int __init scmi_dt_hyp_channel_read(struct dt_device_node *scmi_node,
                                           struct scmi_data *scmi_data,
                                           uint64_t *addr)
{
    uint64_t size;

    if ( !dt_property_read_u32(scmi_node, "arm,smc-id", &scmi_data->func_id) )
    {
        printk(XENLOG_ERR "scmi: unable to read smc-id from DT\n");
        return -ENOENT;
    }

    return scmi_dt_read_channel_addr(scmi_node, addr, &size);
}

static int __init scmi_check_device_permissions(struct scmi_channel *channel)
{
    scmi_msg_header_t hdr = {
        .id = SCMI_BASE_PROTOCOL_MESSAGE_ATTRIBUTES,
        .protocol = SCMI_BASE_PROTOCOL,
    };
    struct scmi_msg_prot_message_attributes_a2p tx = {
        .message_id = SCMI_BASE_SET_DEVICE_PERMISSIONS,
    };
    struct scmi_msg_prot_message_attributes_p2a rx;
    int ret;

    ret = do_smc_xfer(channel, &hdr, &tx, sizeof(tx), &rx, sizeof(rx));
    if ( ret )
        printk(XENLOG_ERR
               "scmi: BASE_SET_DEVICE_PERMISSIONS is required for multi-agent "
               "support (%d)\n", ret);

    return ret;
}

static __init int scmi_probe(struct dt_device_node *scmi_node, const void *data)
{
    uint64_t addr;
    int ret;
    struct scmi_channel *channel;
    unsigned int n_agents;
    scmi_msg_header_t hdr;
    struct scmi_msg_base_attributes_p2a rx;

    ASSERT(scmi_node != NULL);

    /*
     * Only bind to the SCMI node provided by Xen under the xen,sci node
     * (e.g. /chosen/xen/xen_scmi_config/scmi). This avoids binding to firmware
     * SCMI nodes that belong to the host OSPM and keeps the mediator scoped to
     * Xen-provided configuration only.
     */
    if ( !scmi_is_under_xen_sci(scmi_node) )
        return -ENODEV;

    /* Only one management channel: do not clobber the registered one. */
    if ( scmi_data.initialized )
    {
        printk(XENLOG_ERR
               "scmi: only one management channel supported, ignoring %s\n",
               dt_node_full_name(scmi_node));
        return -EEXIST;
    }

    if ( !acpi_disabled )
    {
        printk(XENLOG_WARNING "scmi: is not supported when using ACPI\n");
        return -EINVAL;
    }

    ret = scmi_check_smccc_ver();
    if ( ret )
        return ret;

    ret = scmi_dt_hyp_channel_read(scmi_node, &scmi_data, &addr);
    if ( ret )
        return ret;

    INIT_LIST_HEAD(&scmi_data.channel_list);
    spin_lock_init(&scmi_data.channel_list_lock);

    scmi_data.dt_dev = scmi_node;

    channel = smc_create_channel(SCMI_BASE_AGENT_ID_OWN, scmi_data.func_id,
                                 addr, scmi_node);
    if ( IS_ERR(channel) )
    {
        ret = PTR_ERR(channel);
        goto out;
    }

    /* Mark as Xen management channel before collecting agent ID */
    channel->domain_id = DOMID_XEN;

    /* Request agent id for Xen management channel */
    ret = collect_agent_id(channel);
    if ( ret )
        goto error;

    /* Save the agent id for Xen management channel */
    scmi_data.hyp_channel_agent_id = channel->agent_id;

    hdr.id = SCMI_BASE_PROTOCOL_ATTIBUTES;
    hdr.type = 0;
    hdr.protocol = SCMI_BASE_PROTOCOL;

    ret = do_smc_xfer(channel, &hdr, NULL, 0, &rx, sizeof(rx));
    if ( ret )
        goto error;

    n_agents = SCMI_FIELD_GET(SCMI_BASE_ATTR_NUM_AGENT, rx.attributes);
    printk(XENLOG_DEBUG "scmi: Got agent count %d\n", n_agents);

    ret = scmi_check_device_permissions(channel);
    if ( ret )
        goto error;

    ret = collect_agents(scmi_node);
    if ( ret )
        goto error;

    ret = sci_register(&scmi_ops);
    if ( ret )
    {
        printk(XENLOG_ERR "SCMI: mediator already registered (ret = %d)\n",
               ret);
        goto error;
    }

    scmi_data.initialized = true;
    goto out;

error:
    unmap_channel_memory(channel);
    free_channel_list();
out:
    return ret;
}

static const struct dt_device_match scmi_smc_match[] __initconst = {
    DT_MATCH_COMPATIBLE("arm,scmi-smc"),
    { /* sentinel */ },
};

DT_DEVICE_START(scmi_smc_ma, "SCMI SMC MEDIATOR", DEVICE_FIRMWARE)
        .dt_match = scmi_smc_match,
        .init = scmi_probe,
DT_DEVICE_END

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
