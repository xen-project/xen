/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Per-device firmware data of the IOMMUs: the IOMMU of a device and the IDs
 * the device presents to it.
 *
 * Based on Linux's iommu_fwspec support: include/linux/iommu.h
 *
 * Copyright (C) 2007-2008 Advanced Micro Devices, Inc.
 * Copyright (C) 2019 EPAM Systems Inc.
 */

#ifndef XEN_IOMMU_FWSPEC_H
#define XEN_IOMMU_FWSPEC_H

#include <xen/types.h>

#include <asm/device.h>

/* per-device IOMMU instance data */
struct iommu_fwspec {
    /* this device's IOMMU */
    struct device *iommu_dev;
    /* IOMMU driver private data for this device */
    void *iommu_priv;
    /* number of associated device IDs */
    unsigned int num_ids;
    /* IDs which this device may present to the IOMMU */
    uint32_t ids[];
};

int iommu_fwspec_init(struct device *dev, struct device *iommu_dev);
void iommu_fwspec_free(struct device *dev);
int iommu_fwspec_add_ids(struct device *dev, const uint32_t *ids,
                         unsigned int num_ids);

static inline struct iommu_fwspec *
dev_iommu_fwspec_get(const struct device *dev)
{
    return dev->iommu_fwspec;
}

static inline void dev_iommu_fwspec_set(struct device *dev,
                                        struct iommu_fwspec *fwspec)
{
    dev->iommu_fwspec = fwspec;
}

#endif /* XEN_IOMMU_FWSPEC_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
