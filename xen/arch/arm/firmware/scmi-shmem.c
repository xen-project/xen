/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * SMC shmem transport implementation used by
 * SCI SCMI multi-agent driver.
 *
 * Oleksii Moisieiev <oleksii_moisieiev@epam.com>
 * Copyright (c) 2025 EPAM Systems
 */

#include <xen/err.h>
#include <xen/io.h>
#include <asm/io.h>

#include "scmi-proto.h"
#include "scmi-shmem.h"

static inline int
shmem_channel_status(const struct scmi_shared_mem __iomem *shmem)
{
    return (readl(&shmem->channel_status) &
            SCMI_SHMEM_CHAN_STAT_CHANNEL_FREE) ? 0 : -EBUSY;
}

int scmi_put_message(struct scmi_shared_mem __iomem *shmem,
                     scmi_msg_header_t *hdr, void *data, unsigned int len)
{
    int ret;

    /* Keep the transport layout naturally aligned for 32-bit I/O accesses. */
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, reserved) != 0x00);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, channel_status) != 0x04);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, reserved1) != 0x08);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, flags) != 0x10);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, length) != 0x14);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, msg_header) != 0x18);
    BUILD_BUG_ON(offsetof(struct scmi_shared_mem, msg_payload) != 0x1c);

    if ( (len + offsetof(struct scmi_shared_mem, msg_payload)) >
         SCMI_SHMEM_MAPPED_SIZE )
    {
        printk(XENLOG_ERR
               "scmi: Wrong size of the SMC message. Data is invalid\n");
        return -EINVAL;
    }

    ret = shmem_channel_status(shmem);
    if ( ret )
        return ret;

    /* All control fields use Device memory, which preserves write order. */
    writel_relaxed(0x0, &shmem->channel_status);
    /* Writing 0x0 right now, but "shmem"_FLAG_INTR_ENABLED can be set */
    writel_relaxed(0x0, &shmem->flags);
    writel_relaxed(sizeof(shmem->msg_header) + len, &shmem->length);
    writel_relaxed(pack_scmi_header(hdr), &shmem->msg_header);

    if ( len > 0 && data )
        memcpy_toio(shmem->msg_payload, data, len);

    return 0;
}

int scmi_get_message(const struct scmi_shared_mem __iomem *shmem,
                     scmi_msg_header_t *hdr, void *data, unsigned int len)
{
    int recv_len;
    int ret;
    /*
     * First word of msg_payload carries the returned status; exclude it from
     * recv_len so only the protocol payload is copied back to the caller.
     */
    int pad = sizeof(hdr->status);

    if ( len >= SCMI_SHMEM_MAPPED_SIZE -
         offsetof(struct scmi_shared_mem, msg_payload) )
    {
        printk(XENLOG_ERR
               "scmi: Wrong size of the input SMC message\n");
        return -EINVAL;
    }

    ret = shmem_channel_status(shmem);
    if ( ret )
        return ret;

    recv_len = readl(&shmem->length) - sizeof(shmem->msg_header);

    if ( recv_len < 0 )
    {
        printk(XENLOG_ERR
               "scmi: Wrong size of the SMC message. Data may be invalid\n");
        return -EINVAL;
    }

    unpack_scmi_header(readl(&shmem->msg_header), hdr);

    hdr->status = readl(&shmem->msg_payload);
    recv_len = recv_len > pad ? recv_len - pad : 0;

    ret = scmi_to_xen_errno(hdr->status);
    if ( ret )
    {
        printk(XENLOG_DEBUG "scmi: Error received: %d\n", ret);
        return ret;
    }

    if ( recv_len > len )
    {
        printk(XENLOG_ERR
               "scmi: Not enough buffer for message %d, expecting %d\n",
               recv_len, len);
        return -EINVAL;
    }

    if ( recv_len > 0 )
        memcpy_fromio(data, shmem->msg_payload + pad, recv_len);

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
