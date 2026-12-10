/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Generic part of the SCI (System Control Interface) subsystem.
 *
 * Oleksii Moisieiev <oleksii_moisieiev@epam.com>
 * Copyright (c) 2025 EPAM Systems
 */

#include <xen/acpi.h>
#include <xen/errno.h>
#include <xen/init.h>
#include <xen/sched.h>
#include <xen/types.h>

#include <asm/firmware/sci.h>

static const struct sci_mediator_ops __read_mostly *cur_mediator;

int sci_register(const struct sci_mediator_ops *ops)
{
    if ( cur_mediator )
        return -EEXIST;

    if ( !ops->domain_init || !ops->domain_destroy || !ops->handle_call )
        return -EINVAL;

    /* A grant must be revocable if the rest of an assignment fails. */
    if ( ops->assign_dt_device && !ops->deassign_dt_device )
        return -EINVAL;

    cur_mediator = ops;

    return 0;
};

int __init sci_get_agent_id(const struct dt_device_node *node,
                            const char *property, uint8_t *agent_id)
{
    if ( !cur_mediator )
        return -ENODEV;

    if ( !cur_mediator->get_agent_id )
        return -EOPNOTSUPP;

    return cur_mediator->get_agent_id(node, property, agent_id);
}

bool sci_handle_call(struct cpu_user_regs *regs)
{
    if ( unlikely(!cur_mediator) )
        return false;

    return cur_mediator->handle_call(regs);
}

int sci_domain_init(struct domain *d, struct xen_domctl_createdomain *config)
{
    if ( !cur_mediator )
        return 0;

    return cur_mediator->domain_init(d, config);
}

int sci_domain_sanitise_config(const struct xen_domctl_createdomain *config)
{
    /* Do not create a multi-agent domain silently without SCMI. */
    if ( !cur_mediator )
        return config->arch.arm_sci_type ==
               XEN_DOMCTL_CONFIG_ARM_SCI_SCMI_SMC_MA ? -EINVAL : 0;

    if ( !cur_mediator->domain_sanitise_config )
        return 0;

    return cur_mediator->domain_sanitise_config(config);
}

void sci_domain_destroy(struct domain *d)
{
    if ( !cur_mediator )
        return;

    cur_mediator->domain_destroy(d);
}

int sci_relinquish_resources(struct domain *d)
{
    if ( !cur_mediator )
        return 0;

    if ( !cur_mediator->relinquish_resources )
        return 0;

    return cur_mediator->relinquish_resources(d);
}

bool sci_dt_handle_node(struct domain *d, struct dt_device_node *node)
{
    if ( !cur_mediator )
        return 0;

    if ( !cur_mediator->dom0_dt_handle_node )
        return 0;

    return cur_mediator->dom0_dt_handle_node(d, node);
}

int sci_dt_finalize(struct domain *d, void *fdt)
{
    if ( !cur_mediator )
        return 0;

    if ( !cur_mediator->dom0_dt_finalize )
        return 0;

    return cur_mediator->dom0_dt_finalize(d, fdt);
}

int sci_assign_dt_device(struct domain *d, struct dt_device_node *dev)
{
    struct dt_phandle_args ac_spec;
    int index = 0;
    int ret;

    if ( !cur_mediator )
        return 0;

    if ( !cur_mediator->assign_dt_device )
        return 0;

    while ( !dt_parse_phandle_with_args(dev, "access-controllers",
                                        "#access-controller-cells", index,
                                        &ac_spec) )
    {
        printk(XENLOG_DEBUG "sci: assign device %s to %pd\n",
               dt_node_full_name(dev), d);

        ret = cur_mediator->assign_dt_device(d, &ac_spec);
        if ( ret )
            return ret;

        index++;
    }

    return 0;
}

/*
 * Revoke the access to every access-controllers entry of @dev. All entries
 * are tried; the first error is returned.
 */
static int sci_deassign_dt_device(struct domain *d,
                                  struct dt_device_node *dev)
{
    struct dt_phandle_args ac_spec;
    int index = 0;
    int ret = 0, rc;

    if ( !cur_mediator )
        return 0;

    if ( !cur_mediator->deassign_dt_device )
        return 0;

    while ( !dt_parse_phandle_with_args(dev, "access-controllers",
                                        "#access-controller-cells", index,
                                        &ac_spec) )
    {
        rc = cur_mediator->deassign_dt_device(d, &ac_spec);
        if ( rc )
        {
            printk(XENLOG_WARNING "sci: cannot revoke %s access for %pd\n",
                   dt_node_full_name(dev), d);
            if ( !ret )
                ret = rc;
        }

        index++;
    }

    return ret;
}

int sci_do_domctl(struct xen_domctl *domctl, struct domain *d,
                  XEN_GUEST_HANDLE_PARAM(xen_domctl_t) u_domctl)
{
    struct dt_device_node *dev;
    int ret = 0;

    switch ( domctl->cmd )
    {
    case XEN_DOMCTL_assign_device:
        ret = -ENXIO;
        if ( domctl->u.assign_device.dev != XEN_DOMCTL_DEV_DT )
            break;

        if ( !cur_mediator )
            break;

        if ( !cur_mediator->assign_dt_device )
            break;

        read_lock(&dt_host_lock);

        if ( d->is_dying || domctl->u.assign_device.flags )
            ret = -EINVAL;
        else
            ret = dt_find_node_by_gpath(domctl->u.assign_device.u.dt.path,
                                        domctl->u.assign_device.u.dt.size,
                                        &dev);

        /*
         * Refuse a device the IOMMU path would reject as already assigned,
         * before granting: the revert would revoke its owner's access.
         * domain_list only changes under the domctl lock or with
         * dt_host_lock held for writing.
         */
        if ( !ret && dt_device_is_protected(dev) &&
             !list_empty(&dev->domain_list) )
            ret = -EBUSY;

        if ( !ret )
        {
            ret = sci_assign_dt_device(d, dev);
            /* Do not leave a partial grant behind. */
            if ( ret )
                sci_deassign_dt_device(d, dev);
        }

        read_unlock(&dt_host_lock);

        break;

    case XEN_DOMCTL_deassign_device:
        ret = -ENXIO;
        if ( domctl->u.assign_device.dev != XEN_DOMCTL_DEV_DT )
            break;

        if ( !cur_mediator )
            break;

        if ( !cur_mediator->deassign_dt_device )
            break;

        read_lock(&dt_host_lock);

        /* Same checks as the IOMMU deassign path. */
        if ( domctl->u.assign_device.flags )
            ret = -EINVAL;
        else
            ret = dt_find_node_by_gpath(domctl->u.assign_device.u.dt.path,
                                        domctl->u.assign_device.u.dt.size,
                                        &dev);

        if ( !ret )
            ret = sci_deassign_dt_device(d, dev);

        read_unlock(&dt_host_lock);

        break;

    default:
        /* do not fail here as call is chained with iommu handling */
        break;
    }

    return ret;
}

void sci_revert_domctl(struct xen_domctl *domctl, struct domain *d)
{
    struct dt_device_node *dev;

    /* Only revert what the grant path in sci_do_domctl() could do. */
    if ( domctl->cmd != XEN_DOMCTL_assign_device ||
         domctl->u.assign_device.dev != XEN_DOMCTL_DEV_DT ||
         !cur_mediator || !cur_mediator->assign_dt_device ||
         !cur_mediator->deassign_dt_device )
        return;

    read_lock(&dt_host_lock);

    if ( !dt_find_node_by_gpath(domctl->u.assign_device.u.dt.path,
                                domctl->u.assign_device.u.dt.size, &dev) )
        sci_deassign_dt_device(d, dev);

    read_unlock(&dt_host_lock);
}

static int __init sci_init(void)
{
    struct dt_device_node *np;
    unsigned int num_sci = 0;
    int rc;

    dt_for_each_device_node(dt_host, np)
    {
        rc = device_init(np, DEVICE_FIRMWARE, NULL);
        if ( !rc && num_sci )
        {
            printk(XENLOG_ERR
                   "SCMI: Only one SCI controller is supported. found second %s\n",
                   np->name);
            return -EOPNOTSUPP;
        }
        else if ( !rc )
            num_sci++;
        else if ( rc != -EBADF && rc != -ENODEV )
            return rc;
    }

    return 0;
}

__initcall(sci_init);
