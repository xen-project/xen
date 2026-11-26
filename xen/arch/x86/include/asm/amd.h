/*
 * amd.h - AMD processor specific definitions
 */

#ifndef __AMD_H__
#define __AMD_H__

#include <asm/cpufeature.h>
#include <asm/x86-vendors.h>

/*
 * AMD errata Xen works around, each named after its number in the Revision
 * Guide for the families it affects.
 */

/* Sequential execution across the non-canonical boundary causes hang. */
static inline bool cpu_has_amd_erratum_121(const struct cpuinfo_x86 *c)
{
    return c->vendor == X86_VENDOR_AMD && c->family == 0xf && c->model <= 0x3f;
}

/* Incorrect code bytes fetched after a world switch. */
static inline bool cpu_has_amd_erratum_170(const struct cpuinfo_x86 *c)
{
    return c->vendor == X86_VENDOR_AMD && c->family == 0xf && c->model <= 0x67;
}

/* L1 TLB multi-hit causes #MC. */
static inline bool cpu_has_amd_erratum_383(const struct cpuinfo_x86 *c)
{
    return c->vendor == X86_VENDOR_AMD &&
           (c->family == 0x10 || (c->family == 0x12 && c->model == 0));
}

/* FSINCOS instruction may corrupt %rip. */
static inline bool cpu_has_amd_erratum_573(const struct cpuinfo_x86 *c)
{
    return c->vendor == X86_VENDOR_AMD && c->family >= 0xf && c->family <= 0x12;
}

/*
 * The Zen1 and Zen2 microarchitectures are implemented by AMD (Fam17h) and
 * Hygon (Fam18h) but without simple model number rules.  Instead, use STIBP
 * as a heuristic that distinguishes the two.
 *
 * For Zen3 and Zen4 (Fam19h) the heuristic is the presence of AutoIBRS, as
 * it's Zen4-specific.
 *
 * For Zen5 and Zen6 (Fam1ah) the heuristic is the presence of FRED.
 *
 * The caller is required to perform the appropriate vendor/family checks
 * first.
 */
#define is_zen1_uarch() (!boot_cpu_has(X86_FEATURE_AMD_STIBP))
#define is_zen2_uarch()   boot_cpu_has(X86_FEATURE_AMD_STIBP)
#define is_zen3_uarch() (!boot_cpu_has(X86_FEATURE_AUTO_IBRS))
#define is_zen4_uarch()   boot_cpu_has(X86_FEATURE_AUTO_IBRS)
#define is_zen5_uarch() (!boot_cpu_has(X86_FEATURE_FRED))
#define is_zen6_uarch()   boot_cpu_has(X86_FEATURE_FRED)

extern int8_t opt_allow_unsafe;

void fam10h_check_enable_mmcfg(void);
void check_enable_amd_mmconf_dmi(void);

extern bool amd_acpi_c1e_quirk;
void amd_check_disable_c1e(unsigned int port, u8 value);

extern bool amd_legacy_ssbd;
extern bool amd_virt_spec_ctrl;
bool amd_setup_legacy_ssbd(void);
void amd_set_legacy_ssbd(bool enable);
void amd_set_cpuid_user_dis(bool enable);
void amd_process_freq(const struct cpuinfo_x86 *c, unsigned int *low_mhz,
                      unsigned int *nom_mhz, unsigned int *hi_mhz);

#endif /* __AMD_H__ */
