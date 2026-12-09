#ifndef _LINUX_KERNEL_H
#define _LINUX_KERNEL_H

/*
 * 'kernel.h' contains some often-used function prototypes etc
 */

#include <xen/macros.h>
#include <xen/types.h>

/**
 * __struct_group() - Create a mirrored named and anonyomous struct
 *
 * @TAG: The tag name for the named sub-struct (usually empty)
 * @NAME: The identifier name of the mirrored sub-struct
 * @ATTRS: Any struct attributes (usually empty)
 * @MEMBERS: The member declarations for the mirrored structs
 *
 * Used to create an anonymous union of two structs with identical layout
 * and size: one anonymous and one named. The former's members can be used
 * normally without sub-struct naming, and the latter can be used to
 * reason about the start, end, and size of the group of struct members.
 * The named struct can also be explicitly tagged for layer reuse, as well
 * as both having struct attributes appended.
 */
#define __struct_group(TAG, NAME, ATTRS, MEMBERS...) \
    union { \
        struct { MEMBERS } ATTRS; \
        struct TAG { MEMBERS } ATTRS NAME; \
    } ATTRS

/*
 * Check at compile time that something is of a particular type.
 * Always evaluates to 1 so you may use it easily in comparisons.
 */
#define typecheck(type,x)                       \
({	type __dummy;                           \
	typeof(x) __dummy2;                     \
	(void)(&__dummy == &__dummy2);          \
	1;                                      \
})

/* SAF-0-safe */
extern char _start[], _end[];
#define is_kernel(p) ({                                          \
    unsigned long p_ = (unsigned long)(p);                       \
    (p_ >= (unsigned long)_start) && (p_ < (unsigned long)_end); \
})

/* SAF-0-safe */
extern char _stext[], _etext[];
#define is_kernel_text(p) ({                                       \
    unsigned long p_ = (unsigned long)(p);                         \
    (p_ >= (unsigned long)_stext) && (p_ < (unsigned long)_etext); \
})

/* SAF-0-safe */
extern const char _srodata[], _erodata[];
#define is_kernel_rodata(p) ({                                         \
    unsigned long p_ = (unsigned long)(p);                             \
    (p_ >= (unsigned long)_srodata) && (p_ < (unsigned long)_erodata); \
})

/* SAF-0-safe */
extern char _sinittext[], _einittext[];
#define is_kernel_inittext(p) ({                                           \
    unsigned long p_ = (unsigned long)(p);                                 \
    (p_ >= (unsigned long)_sinittext) && (p_ < (unsigned long)_einittext); \
})

extern enum system_state {
    SYS_STATE_early_boot,
    SYS_STATE_boot,
    SYS_STATE_smp_boot,
    SYS_STATE_active,
    SYS_STATE_suspend,
    SYS_STATE_resume
} system_state;

bool is_active_kernel_text(unsigned long addr);

extern const char xen_config_data[];
extern const unsigned int xen_config_data_size;

struct cpu_user_regs;
struct vcpu;

void cf_check show_execution_state(const struct cpu_user_regs *regs);
void vcpu_show_execution_state(struct vcpu *v);

#endif /* _LINUX_KERNEL_H */

