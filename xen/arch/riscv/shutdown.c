/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <xen/console.h>
#include <xen/delay.h>
#include <xen/shutdown.h>

#include <asm/sbi.h>

void machine_halt(void)
{
    /* Flush pending console output and make later printk() synchronous. */
    console_start_sync();

    sbi_system_reset(SBI_SRST_RESET_TYPE_SHUTDOWN,
                     SBI_SRST_RESET_REASON_NONE);

    /* Fall back to the legacy call if SRST isn't supported or failed. */
    sbi_shutdown();

    /* TODO: Cope with sbi_shutdown() not being implemented. */

    for ( ;; )
        asm volatile ( "wfi" );

    unreachable();
}

void machine_restart(unsigned int delay_millisecs)
{
    /* Flush pending console output and make later printk() synchronous. */
    console_start_sync();

    mdelay(delay_millisecs);

    /* OpenSBI halts the other harts itself before resetting the system. */
    sbi_system_reset(SBI_SRST_RESET_TYPE_COLD_REBOOT,
                     SBI_SRST_RESET_REASON_NONE);

    /* Fall back to halting if SRST isn't supported or failed. */
    machine_halt();
}
