/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Functions to maintain the per-device firmware data of the IOMMUs.
 *
 * Based on Linux's iommu_fwspec support: drivers/iommu/iommu.c
 *
 * Copyright (C) 2007-2008 Advanced Micro Devices, Inc.
 * Copyright (C) 2019 EPAM Systems Inc.
 */

#include <xen/errno.h>
#include <xen/iommu-fwspec.h>
#include <xen/xvmalloc.h>

int iommu_fwspec_init(struct device *dev, struct device *iommu_dev)
{
    struct iommu_fwspec *fwspec = dev_iommu_fwspec_get(dev);

    if ( fwspec )
    {
        /* We expect the device to be protected by only one IOMMU. */
        if ( fwspec->iommu_dev != iommu_dev )
            return -EINVAL;

        return 0;
    }

    /*
     * Allocate with ids[1] to avoid the re-allocation in the common case
     * where a device has a single device ID.
     */
    fwspec = xvzalloc_flex_struct(struct iommu_fwspec, ids, 1);
    if ( !fwspec )
        return -ENOMEM;

    fwspec->iommu_dev = iommu_dev;
    dev_iommu_fwspec_set(dev, fwspec);

    return 0;
}

void iommu_fwspec_free(struct device *dev)
{
    XVFREE(dev->iommu_fwspec);
}

int iommu_fwspec_add_ids(struct device *dev, const uint32_t *ids,
                         unsigned int num_ids)
{
    struct iommu_fwspec *fwspec = dev_iommu_fwspec_get(dev);
    unsigned int i;

    if ( !fwspec )
        return -EINVAL;

    fwspec = xvrealloc_flex_struct(fwspec, ids, fwspec->num_ids + num_ids);
    if ( !fwspec )
        return -ENOMEM;

    dev_iommu_fwspec_set(dev, fwspec);

    for ( i = 0; i < num_ids; i++ )
        fwspec->ids[fwspec->num_ids + i] = ids[i];

    fwspec->num_ids += num_ids;

    return 0;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
