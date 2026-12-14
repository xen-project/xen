/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Originally taken for Linux kernel v6.12-rc3.
 *
 * Copyright (C) 2015 ARM Ltd.
 * Copyright (C) 2017 SiFive
 * Copyright (C) 2024 Vates
 */

#include <xen/bitmap.h>
#include <xen/bootfdt.h>
#include <xen/ctype.h>
#include <xen/device_tree.h>
#include <xen/errno.h>
#include <xen/init.h>
#include <xen/lib.h>
#include <xen/sched.h>
#include <xen/sections.h>
#include <xen/xvmalloc.h>

#include <asm/cpufeature.h>
#include <asm/csr.h>
#include <asm/fixmap.h>

#ifdef CONFIG_ACPI
# error "cpufeature.c functions should be updated to support ACPI"
#endif

struct riscv_isa_ext_data {
    unsigned int id;
    const char *name;
};

#define RISCV_ISA_EXT_DATA(ext_name)            \
{                                               \
    .id = RISCV_ISA_EXT_ ## ext_name,           \
    .name = #ext_name,                          \
}

/*
 * Which guests an extension may be handed out to, by guest XLEN.
 *
 * These flags express Xen's policy, not the ISA's rules: extensions which
 * are architecturally tied to one XLEN (Zilsd on RV32, say) need no special
 * treatment here, as they can only ever appear in the "riscv,isa" of a host
 * of that XLEN, and guest_isa is masked against the host ISA bitmap anyway.
 * They are only of use for extensions Xen chooses not to expose to guests of
 * a given width despite the hardware implementing them.
 */
#define RISCV_ISA_EXT_GUEST_NONE 0
#define RISCV_ISA_EXT_GUEST_RV32 (1U << 0)
#define RISCV_ISA_EXT_GUEST_RV64 (1U << 1)
#define RISCV_ISA_EXT_GUEST_ANY  (RISCV_ISA_EXT_GUEST_RV32 | \
                                  RISCV_ISA_EXT_GUEST_RV64)

/*
 * Guests are of the same width as Xen itself for the time being; once guest
 * XLEN can differ from host XLEN (hstatus.VSXL), this becomes a per-domain
 * property, just as guest_isa below does.
 */
#if defined(CONFIG_RISCV_32)
#define RISCV_ISA_EXT_GUEST_XLEN RISCV_ISA_EXT_GUEST_RV32
#elif defined(CONFIG_RISCV_64)
#define RISCV_ISA_EXT_GUEST_XLEN RISCV_ISA_EXT_GUEST_RV64
#else
# error "Unsupported RISC-V bitness"
#endif

struct riscv_isa_ext_entry {
    unsigned int id;
    const char *name;
    unsigned int guest_flags;
};

#define RISCV_ISA_EXT_ENTRY(ext_name, guest)        \
{                                                   \
    .id          = RISCV_ISA_EXT_ ## ext_name,      \
    .name        = #ext_name,                       \
    .guest_flags = RISCV_ISA_EXT_GUEST_ ## guest,   \
}

/* Host ISA bitmap */
static __ro_after_init DECLARE_BITMAP(riscv_isa, RISCV_ISA_EXT_MAX);

/*
 * ISA bitmap handed out to every guest.
 *
 * All guests are given the same extensions for the time being, so this is
 * computed once out of riscv_isa_ext[] and riscv_isa, rather than redoing
 * the walk for every domain created.  Should per-domain ISA policy ever be
 * introduced, this will need to become per-domain again.
 */
static __ro_after_init DECLARE_BITMAP(guest_isa, RISCV_ISA_EXT_MAX);

/* "riscv,isa" string corresponding to guest_isa, shared by all domains. */
static char *__ro_after_init guest_isa_str;

static int __init dt_get_cpuid_from_node(const struct dt_device_node *cpu,
                                         unsigned long *dt_cpuid)
{
    const __be32 *prop;
    unsigned int reg_len;

    /*
     * For debug purpose check dt_n_size_cells(cpu) value.
     *
     * Based on DT's bindings [1] and RISC-V's DTS files in kernel #size-cells
     * for cpu node is expected to be 0.
     *
     * [1] https://www.kernel.org/doc/Documentation/devicetree/bindings/riscv/cpus.txt
     */
    if ( dt_n_size_cells(cpu) != 0 )
        printk("DT's cpu node `%s`: #size-cells %d\n",
               dt_node_full_name(cpu), dt_n_size_cells(cpu));

    prop = dt_get_property(cpu, "reg", &reg_len);
    if ( !prop )
    {
        printk("cpu node `%s`: has no reg property\n", dt_node_full_name(cpu));
        return -EINVAL;
    }

    if ( reg_len < dt_cells_to_size(dt_n_addr_cells(cpu)) )
    {
        printk("cpu node `%s`: reg property too short\n",
               dt_node_full_name(cpu));
        return -EINVAL;
    }

    /*
     * It is safe to convert `paddr_t` to `unsigned long` as dt_read_paddr()
     * in the context of this function returns cpuid which according to RISC-V
     * specification could be from 0 to ((1ULL << (MXLEN)) - 1), where
     * MXLEN=32 for RV32 and MXLEN=64 for RV64.
     */
    *dt_cpuid = dt_read_paddr(prop, dt_n_addr_cells(cpu));

    return 0;
}

/*
 * The canonical order of ISA extension names in the ISA string is defined in
 * chapter 27 of the unprivileged specification.
 *
 * The specification uses vague wording, such as should, when it comes to
 * ordering, so for our purposes the following rules apply:
 *
 * 1. All multi-letter extensions must be separated from other extensions by an
 *    underscore.
 *
 * 2. Additional standard extensions (starting with 'Z') must be sorted after
 *    single-letter extensions and before any higher-privileged extensions.
 *
 * 3. The first letter following the 'Z' conventionally indicates the most
 *    closely related alphabetical extension category, IMAFDQLCBKJTPVH.
 *    If multiple 'Z' extensions are named, they must be ordered first by
 *    category, then alphabetically within a category.
 *
 * 4. Standard supervisor-level extensions (starting with 'S') must be listed
 *    after standard unprivileged extensions.  If multiple supervisor-level
 *    extensions are listed, they must be ordered alphabetically.
 *
 * 5. Standard machine-level extensions (starting with 'Zxm') must be listed
 *    after any lower-privileged, standard extensions.  If multiple
 *    machine-level extensions are listed, they must be ordered
 *    alphabetically.
 *
 * 6. Non-standard extensions (starting with 'X') must be listed after all
 *    standard extensions. If multiple non-standard extensions are listed, they
 *    must be ordered alphabetically.
 *
 * An example string following the order is:
 *    rv64imadc_zifoo_zigoo_zafoo_sbar_scar_zxmbaz_xqux_xrux
 *
 * New entries to this struct should follow the ordering rules described above.
 *
 * Extension name must be all lowercase (according to device-tree binding)
 * and strncmp() is used in match_isa_ext() to compare extension names instead
 * of strncasecmp().
 */
static const struct riscv_isa_ext_entry __initconstrel riscv_isa_ext[] = {
    RISCV_ISA_EXT_ENTRY(i,              ANY),
    RISCV_ISA_EXT_ENTRY(m,              ANY),
    RISCV_ISA_EXT_ENTRY(a,              ANY),
    RISCV_ISA_EXT_ENTRY(f,              NONE),
    RISCV_ISA_EXT_ENTRY(d,              NONE),
    RISCV_ISA_EXT_ENTRY(q,              NONE),
    RISCV_ISA_EXT_ENTRY(c,              ANY),
    RISCV_ISA_EXT_ENTRY(v,              NONE),
    RISCV_ISA_EXT_ENTRY(h,              NONE),
    RISCV_ISA_EXT_ENTRY(zicntr,         ANY),
    RISCV_ISA_EXT_ENTRY(zicsr,          ANY),
    RISCV_ISA_EXT_ENTRY(zifencei,       ANY),
    RISCV_ISA_EXT_ENTRY(zihintpause,    ANY),
    RISCV_ISA_EXT_ENTRY(zihpm,          ANY),
    RISCV_ISA_EXT_ENTRY(zba,            ANY),
    RISCV_ISA_EXT_ENTRY(zbb,            ANY),
    RISCV_ISA_EXT_ENTRY(zbs,            ANY),
    RISCV_ISA_EXT_ENTRY(smaia,          NONE),
    RISCV_ISA_EXT_ENTRY(smstateen,      NONE),
    RISCV_ISA_EXT_ENTRY(ssaia,          ANY),
    RISCV_ISA_EXT_ENTRY(sstc,           NONE),
    RISCV_ISA_EXT_ENTRY(svade,          NONE),
    RISCV_ISA_EXT_ENTRY(svadu,          NONE),
    RISCV_ISA_EXT_ENTRY(svpbmt,         NONE),
};

/* Keep in sync with docs/misc/riscv/booting.txt. */
static const struct riscv_isa_ext_data __initconst required_extensions[] = {
    RISCV_ISA_EXT_DATA(i),
    RISCV_ISA_EXT_DATA(m),
    RISCV_ISA_EXT_DATA(a),
#ifdef CONFIG_RISCV_ISA_C
    RISCV_ISA_EXT_DATA(c),
#endif
    RISCV_ISA_EXT_DATA(h),
    RISCV_ISA_EXT_DATA(zicsr),
    RISCV_ISA_EXT_DATA(zifencei),
    RISCV_ISA_EXT_DATA(zbb),
    RISCV_ISA_EXT_DATA(svpbmt),
};

static bool __init is_lowercase_extension_name(const char *str)
{
    /*
     * `str` could contain full riscv,isa string from device tree so one
     * of the stop conditions is checking for '_' as extensions are
     * separated by '_'.
     */
    for ( unsigned int i = 0; (str[i] != '\0') && (str[i] != '_'); i++ )
        if ( !isdigit(str[i]) && !islower(str[i]) )
            return false;

    return true;
}

static void __init match_isa_ext(const char *name, const char *name_end,
                                 unsigned long *bitmap)
{
    const size_t riscv_isa_ext_count = ARRAY_SIZE(riscv_isa_ext);

    for ( unsigned int i = 0; i < riscv_isa_ext_count; i++ )
    {
        const struct riscv_isa_ext_entry *ext = &riscv_isa_ext[i];

        /*
         * `ext->name` (according to initialization of riscv_isa_ext[]
         * elements) must be all in lowercase.
         */
        ASSERT(is_lowercase_extension_name(ext->name));

        if ( (name_end - name == strlen(ext->name)) &&
             !memcmp(name, ext->name, name_end - name) )
        {
            __set_bit(ext->id, bitmap);
            break;
        }
    }
}

static int __init riscv_isa_parse_string(const char *isa,
                                         unsigned long *out_bitmap)
{
    if ( (isa[0] != 'r') || (isa[1] != 'v') )
        return -EINVAL;

#if defined(CONFIG_RISCV_32)
    if ( (isa[2] != '3') || (isa[3] != '2') )
        return -EINVAL;
#elif defined(CONFIG_RISCV_64)
    if ( (isa[2] != '6') || (isa[3] != '4') )
        return -EINVAL;
#else
# error "unsupported RISC-V bitness"
#endif

    /*
     * In unpriv. specification (*_20240411) is mentioned the following:
     * (1) A RISC-V ISA is defined as a base integer ISA, which must be
     *     present in any implementation, plus optional extensions to
     *     the base ISA.
     * (2) Chapter 6 describes the RV32E and RV64E subset variants of
     *     the RV32I or RV64I base instruction sets respectively, which
     *     have been added to support small microcontrollers, and which
     *     have half the number of integer registers.
     *
     * What means that isa should contain, at least, I or E.
     *
     * As Xen isn't expected to be run on microcontrollers and according
     * to device tree binding the first extension should be "i".
     */
    if ( isa[4] != 'i' )
        return -EINVAL;

    isa += 4;

    while ( *isa )
    {
        const char *ext = isa++;
        const char *ext_end = isa;

        switch ( *ext )
        {
        case 'x':
            printk_once("Vendor extensions are ignored in riscv,isa\n");
            /*
             * To skip an extension, we find its end.
             * As multi-letter extensions must be split from other multi-letter
             * extensions with an "_", the end of a multi-letter extension will
             * either be the null character or the "_" at the start of the next
             * multi-letter extension.
             */
            for ( ; *isa && *isa != '_'; ++isa )
                if ( unlikely(!isalnum(*isa)) )
                    goto riscv_isa_parse_string_err;

            ext_end = NULL;
            break;

        case 's':
            /*
             * Workaround for invalid single-letter 's' & 'u' (QEMU):
             *   Before QEMU 7.1 it was an issue with misa to ISA string
             *   conversion:
             *     https://patchwork.kernel.org/project/qemu-devel/patch/dee09d708405075420b29115c1e9e87910b8da55.1648270894.git.research_trasio@irq.a4lg.com/#24792587
             *   Additional details of the workaround on Linux kernel side:
             *     https://lore.kernel.org/linux-riscv/ae93358e-e117-b43d-faad-772c529f846c@irq.a4lg.com/#t
             *
             * No need to set the bit in riscv_isa as 's' & 'u' are
             * not valid ISA extensions. It works unless the first
             * multi-letter extension in the ISA string begins with
             * "Su" and is not prefixed with an underscore.
             */
            if ( ext[-1] != '_' && ext[1] == 'u' )
            {
                ++isa;
                ext_end = NULL;
                break;
            }
            fallthrough;
        case 'z':
            /*
             * Before attempting to parse the extension itself, we find its end.
             * As multi-letter extensions must be split from other multi-letter
             * extensions with an "_", the end of a multi-letter extension will
             * either be the null character or the "_" at the start of the next
             * multi-letter extension.
             *
             * Next, as the extensions version is currently ignored, we
             * eliminate that portion. This is done by parsing backwards from
             * the end of the extension, removing any numbers. This may be a
             * major or minor number however, so the process is repeated if a
             * minor number was found.
             *
             * ext_end is intended to represent the first character *after* the
             * name portion of an extension, but will be decremented to the last
             * character itself while eliminating the extensions version number.
             * A simple re-increment solves this problem.
             */
            for ( ; *isa && *isa != '_'; ++isa )
                if ( unlikely(!isalnum(*isa)) )
                    goto riscv_isa_parse_string_err;

            ext_end = isa;

            if ( !isdigit(ext_end[-1]) )
                break;

            while ( isdigit(*--ext_end) )
                ;

            if ( ext_end[0] != 'p' || !isdigit(ext_end[-1]) )
            {
                ++ext_end;
                break;
            }

            while ( isdigit(*--ext_end) )
                ;

            ++ext_end;
            break;

        /*
         * If someone mentioned `b` extension in riscv,isa instead of Zb{a,b,s}
         * explicitly then set bits exlicitly in out_bitmap to satisfy
         * requirement of Zbb (mentioned in required_extensions[]).
         */
        case 'b':
            __set_bit(RISCV_ISA_EXT_zba, out_bitmap);
            __set_bit(RISCV_ISA_EXT_zbb, out_bitmap);
            __set_bit(RISCV_ISA_EXT_zbs, out_bitmap);
            fallthrough;
        default:
            /*
             * Things are a little easier for single-letter extensions, as they
             * are parsed forwards.
             *
             * After checking that our starting position is valid, we need to
             * ensure that, when isa was incremented at the start of the loop,
             * that it arrived at the start of the next extension.
             *
             * If we are already on a non-digit, there is nothing to do. Either
             * we have a multi-letter extension's _, or the start of an
             * extension.
             *
             * Otherwise we have found the current extension's major version
             * number. Parse past it, and a subsequent p/minor version number
             * if present. The `p` extension must not appear immediately after
             * a number, so there is no fear of missing it.
             */
            if ( unlikely(!isalpha(*ext)) )
                goto riscv_isa_parse_string_err;

            if ( !isdigit(*isa) )
                break;

            while ( isdigit(*++isa) )
                ;

            if ( *isa != 'p' )
                break;

            if ( !isdigit(*++isa) )
            {
                --isa;
                break;
            }

            while ( isdigit(*++isa) )
                ;

            break;
        }

        /*
         * The parser expects that at the start of an iteration isa points to the
         * first character of the next extension. As we stop parsing an extension
         * on meeting a non-alphanumeric character, an extra increment is needed
         * where the succeeding extension is a multi-letter prefixed with an "_".
         */
        if ( *isa == '_' )
            ++isa;

        if ( unlikely(!ext_end) )
            continue;

        match_isa_ext(ext, ext_end, out_bitmap);
    }

    return 0;

 riscv_isa_parse_string_err:
    printk("illegal symbol '%c' in riscv,isa string\n", *isa);
    return -EINVAL;
}

static void __init riscv_fill_hwcap_from_isa_string(void)
{
    const struct dt_device_node *cpus = dt_find_node_by_path("/cpus");
    const struct dt_device_node *cpu;

    if ( !cpus )
    {
        printk("Missing /cpus node in the device tree?\n");
        return;
    }

    dt_for_each_child_node(cpus, cpu)
    {
        DECLARE_BITMAP(this_isa, RISCV_ISA_EXT_MAX);
        const char *isa;
        unsigned long cpuid;

        bitmap_zero(this_isa, RISCV_ISA_EXT_MAX);

        if ( !dt_device_type_is_equal(cpu, "cpu") )
            continue;

        if ( !dt_device_is_available(cpu) )
            continue;

        if ( dt_get_cpuid_from_node(cpu, &cpuid) < 0 )
            continue;

        if ( dt_property_read_string(cpu, "riscv,isa", &isa) )
        {
            printk("Unable to find \"riscv,isa\" devicetree entry "
                   "for DT's cpu%ld node\n", cpuid);
            continue;
        }

        for ( unsigned int i = 0; (isa[i] != '\0'); i++ )
            if ( !isdigit(isa[i]) && (isa[i] != '_') && !islower(isa[i]) )
                panic("According to DT binding riscv,isa must be lowercase\n");

        if ( riscv_isa_parse_string(isa, this_isa) )
            panic("Check riscv,isa in dts file\n");

        if ( bitmap_empty(riscv_isa, RISCV_ISA_EXT_MAX) )
            bitmap_copy(riscv_isa, this_isa, RISCV_ISA_EXT_MAX);
        else
            bitmap_and(riscv_isa, riscv_isa, this_isa, RISCV_ISA_EXT_MAX);
    }
}

static bool __init has_isa_extensions_property(void)
{
    const struct dt_device_node *cpus = dt_find_node_by_path("/cpus");
    const struct dt_device_node *cpu;

    if ( !cpus )
    {
        printk("Missing /cpus node in the device tree?\n");
        return false;
    }

    dt_for_each_child_node(cpus, cpu)
    {
        const char *isa;

        if ( !dt_device_type_is_equal(cpu, "cpu") )
            continue;

        if ( !dt_device_is_available(cpu) )
            continue;

        if ( dt_property_read_string(cpu, "riscv,isa-extensions", &isa) )
            continue;

        return true;
    }

    return false;
}

bool riscv_isa_extension_available(const unsigned long *isa_bitmap,
                                   enum riscv_isa_ext_id id)
{
    if ( !isa_bitmap )
        isa_bitmap = riscv_isa;

    if ( id >= RISCV_ISA_EXT_MAX )
        return false;

    return test_bit(id, isa_bitmap);
}

static int __init build_guest_isa_str(char *buf, size_t size)
{
    char *p = buf;
    size_t left = size;
    int total;

#if defined(CONFIG_RISCV_32)
    total = snprintf(p, left, "rv32");
#elif defined(CONFIG_RISCV_64)
    total = snprintf(p, left, "rv64");
#else
#   error "Unsupported RISC-V bitness"
#endif

    if ( total < 0 )
        return total;

    if ( buf )
    {
        if ( (size_t)total >= left )
            return -ENOSPC;

        p += total;
        left -= total;
    }

    for ( unsigned int i = 0; i < ARRAY_SIZE(riscv_isa_ext); i++ )
    {
        const struct riscv_isa_ext_entry *ext = &riscv_isa_ext[i];
        int ret;

        if ( !riscv_isa_extension_available(guest_isa, ext->id) )
            continue;

        ret = snprintf(p, left, "%s%s",
                       ext->id >= RISCV_ISA_EXT_BASE ? "_" : "",
                       ext->name);
        if ( ret < 0 )
            return ret;

        total += ret;

        if ( buf )
        {
            if ( (size_t)ret >= left )
                return -ENOSPC;

            p += ret;
            left -= ret;
        }
    }

    return total;
}

static void __init compute_guest_isa(void)
{
    int len;

    for ( unsigned int i = 0; i < ARRAY_SIZE(riscv_isa_ext); i++ )
    {
        const struct riscv_isa_ext_entry *ext = &riscv_isa_ext[i];

        if ( (ext->guest_flags & RISCV_ISA_EXT_GUEST_XLEN) &&
             riscv_isa_extension_available(NULL, ext->id) )
            __set_bit(ext->id, guest_isa);
    }

    /*
     * All domains are given the same guest ISA, so the "riscv,isa" string
     * is built only once here and then shared by all of them.
     */
    if ( (len = build_guest_isa_str(NULL, 0)) < 0 )
        panic("Failed to calculate guest \"riscv,isa\" length: %d\n", len);

    if ( !(guest_isa_str = xvmalloc_array(char, len + 1)) )
        panic("Failed to allocate guest \"riscv,isa\" string\n");

    if ( build_guest_isa_str(guest_isa_str, len + 1) != len )
        panic("Failed to build guest \"riscv,isa\" string\n");
}

void init_guest_isa(struct domain *d)
{
    d->arch.isa = guest_isa;
}

const char *get_guest_isa_str(void)
{
    return guest_isa_str;
}

/*
 * Probe whether hardware updates the PTE A/D bits by reading through an alias
 * mapping whose A and D bits are clear. Observing A set, even by a speculative
 * access, implies Svadu, as Svade only allows A to be set by software.
 */
static bool __init probe_hw_ad_update(void)
{
    vaddr_t va = FIXMAP_ADDR(FIX_MISC);
    pte_t *entry = &xen_fixmap[FIX_MISC];
    bool a_set = false;

    ASSERT(!pte_is_valid(*entry));

    /*
     * set_fixmap() can't be used, as pt_update_entry() always sets A and D.
     *
     * A and D belong to the PTE, not to the page, so a new PTE with A and D
     * clear can point to any RAM page, whatever its other mappings. Use the
     * first page of the Xen image, and map it read-only so that Xen can't be
     * corrupted through this alias.
     */
    write_pte(entry, pte_from_mfn(maddr_to_mfn(virt_to_maddr(_start)),
                                  PTE_VALID | PTE_READABLE));
    flush_tlb_one_local(va);

    /* Read from the alias, handling page fault */
    asm_inline goto (
        "1: lw zero, 0(%[va])\n"
        ASM_EXTABLE(1b, %l[out])
        :
        : [va] "r" (va)
        : "memory"
        : out );

    /* Check to see if hardware set A. */
    RISCV_FENCE(r, r);
    a_set = read_pte(entry).pte & PTE_ACCESSED;

 out:
    write_pte(entry, (pte_t){});
    flush_tlb_one_local(va);

    return a_set;
}

void __init riscv_fill_hwcap(void)
{
    unsigned int i;
    const size_t req_extns_amount = ARRAY_SIZE(required_extensions);
    bool all_extns_available = true;
    unsigned long tmp;

    riscv_fill_hwcap_from_isa_string();

    if ( bitmap_empty(riscv_isa, RISCV_ISA_EXT_MAX) )
    {
        const char *failure_msg = has_isa_extensions_property() ?
                                  "\"riscv,isa-extension\" isn't supported" :
                                  "\"riscv,isa\" parsing failed";

        panic("HW capabilities parsing failed: %s\n", failure_msg);
    }

    if ( csr_read_safe(CSR_STIMECMP, &tmp) )
    {
        dprintk(XENLOG_DEBUG,
                "SSTC detected; supported for Xen use, but not for guests\n");

        /*
         * As there is no any guarantee that SSTC will be added to riscv,isa
         * property by OpenSBI(it doesn't add it now) or whatever ran before
         * Xen, it is needed to set this bit manually.
         *
         * Guest isolation is maintained by not setting ENVCFG_STCE in henvcfg.
         */
        __set_bit(RISCV_ISA_EXT_sstc, riscv_isa);
    }

    /* hstateen0 is accessible only if M-mode has set mstateen0.SE0 */
    if ( riscv_isa_extension_available(NULL, RISCV_ISA_EXT_smstateen) &&
         !csr_read_safe(CSR_HSTATEEN0, &tmp) )
        panic("Smstateen: hstateen0 is not accessible from HS-mode\n"
              "Firmware (M-mode) left mstateen0.SE0 (bit 63) clear\n"
              "Please update OpenSBI / M-mode firmware\n");

    /*
     * Zihintpause isn't mandatory: the encoding used by cpu_relax() is a
     * HINT which executes as a no-op on hardware without the extension.
     * Report it, as a platform may provide its own way to hint a spin-wait
     * loop, which then has to be wired up in cpu_relax().
     */
    if ( !riscv_isa_extension_available(NULL, RISCV_ISA_EXT_zihintpause) )
        printk(XENLOG_WARNING
               "Zihintpause unavailable: cpu_relax() gives the CPU no hint; "
               "wire up this platform's pause equivalent in cpu_relax()\n");

    /*
     * The privileged spec allows exactly two schemes for updating the PTE A
     * and D bits:
     *  1) hardware sets them on access and on write;
     *  2) accessing a page whose A and/or D bit is clear raises a page fault,
     *     so that software can set them (ratified as Svade).
     *
     * Every implementation uses one of them, but may predate the extensions
     * and advertise neither. In that case, trust the hardware probe.
     */
    if ( !riscv_isa_extension_available(NULL, RISCV_ISA_EXT_svade) &&
         !riscv_isa_extension_available(NULL, RISCV_ISA_EXT_svadu) )
    {
        bool hw_update = probe_hw_ad_update();

        __set_bit(hw_update ? RISCV_ISA_EXT_svadu : RISCV_ISA_EXT_svade,
                  riscv_isa);
        printk(XENLOG_WARNING
               "Svade/Svadu missing from \"riscv,isa\" - probed as %s\n",
               hw_update ? "svadu" : "svade");
    }

    for ( i = 0; i < req_extns_amount; i++ )
    {
        const struct riscv_isa_ext_data ext = required_extensions[i];

        if ( !riscv_isa_extension_available(NULL, ext.id) )
        {
            printk("Xen requires extension: %s\n", ext.name);
            all_extns_available = false;
        }
    }

    if ( !all_extns_available )
        panic("Look why the extensions above are needed in "
              "https://xenbits.xenproject.org/docs/unstable/misc/riscv/booting.txt\n");

    compute_guest_isa();
}
