#ifndef __ASM_ARM_ARM64_FLUSHTLB_H__
#define __ASM_ARM_ARM64_FLUSHTLB_H__

/*
 * Every invalidation operation use the following patterns:
 *
 * DSB ISHST        ; Ensure prior page-tables updates have completed
 * TLBI...          ; Invalidate the TLB
 * DSB ISH          ; Ensure the TLB invalidation has completed
 * ISB              ; See explanation below
 *
 * ARM64_WORKAROUND_REPEAT_TLBI:
 * Modification of the translation table for a virtual address might lead to
 * read-after-read ordering violation.
 * The workaround repeats TLBI+DSB ISH operation for broadcast TLB flush
 * operations. The workaround is not needed for local operations.
 *
 * It is sufficient for the additional TLBI to use *any* operation which will
 * be broadcast, regardless of which translation regime or stage of translation
 * the operation applies to. TLBI VALE2IS is used passing XZR. While there is
 * an identity mapping there, it's only used during suspend/resume, CPU on/off,
 * so the impact (performance if any) is negligible.
 *
 * For Xen page-tables the ISB will discard any instructions fetched
 * from the old mappings.
 *
 * For the Stage-2 page-tables the ISB ensures the completion of the DSB
 * (and therefore the TLB invalidation) before continuing. So we know
 * the TLBs cannot contain an entry for a mapping we may have removed.
 *
 * Note that for local TLB flush, using non-shareable (nsh) is sufficient
 * (see D5-4929 in ARM DDI 0487H.a). Although, the memory barrier in
 * for the workaround is left as inner-shareable to match with Linux
 * v6.19.
 */
#define TLB_HELPER_LOCAL(name, tlbop)            \
static inline void name(void)                    \
{                                                \
    asm_inline volatile (                        \
        "dsb  nshst;"                            \
        "tlbi "  # tlbop  ";"                    \
        "dsb  nsh;"                              \
        "isb;"                                   \
        : : : "memory");                         \
}

#define TLB_HELPER(name, tlbop)                       \
static inline void name(void)                         \
{                                                     \
    asm_inline volatile (                             \
        "dsb  ishst;"                                 \
        "tlbi "  # tlbop  ";"                         \
        ALTERNATIVE(                                  \
            "nop; nop;",                              \
            "dsb  ish;"                               \
            "tlbi vale2is, xzr;",                     \
            ARM64_WORKAROUND_REPEAT_TLBI,             \
            CONFIG_ARM64_WORKAROUND_REPEAT_TLBI)      \
        "dsb  ish;"                                   \
        "isb;"                                        \
        : : : "memory"); \
}

/* Flush local TLBs, current VMID only. */
TLB_HELPER_LOCAL(flush_guest_tlb_local, vmalls12e1)

/* Flush innershareable TLBs, current VMID only */
TLB_HELPER(flush_guest_tlb, vmalls12e1is)

/* Flush local TLBs, current VMID, stage-1 only */
TLB_HELPER_LOCAL(flush_guest_tlb_s1_local, vmalle1)

/* Flush local TLBs, all VMIDs, non-hypervisor mode */
TLB_HELPER_LOCAL(flush_all_guests_tlb_local, alle1)

/* Flush innershareable TLBs, all VMIDs, non-hypervisor mode */
TLB_HELPER(flush_all_guests_tlb, alle1is)

/* Flush all hypervisor mappings from the TLB of the local processor. */
TLB_HELPER_LOCAL(flush_xen_tlb_local, alle2)

#undef TLB_HELPER_LOCAL
#undef TLB_HELPER

/*
 * FLush TLB by VA. This will likely be used in a loop, so the caller
 * is responsible to use the appropriate memory barriers before/after
 * the sequence.
 */

/* Flush TLB of local processor for address va. */
static inline void __flush_xen_tlb_one_local(vaddr_t va)
{
    asm_inline volatile (
        "tlbi vae2, %0" : : "r" (va >> PAGE_SHIFT) : "memory");
}

/* Flush TLB of all processors in the inner-shareable domain for address va. */
static inline void __flush_xen_tlb_one(vaddr_t va)
{
    asm_inline volatile (
        "tlbi vae2is, %0" : : "r" (va >> PAGE_SHIFT) : "memory");
}

/*
 * ARM64_WORKAROUND_REPEAT_TLBI:
 * For all relevant erratas it is only necessary to execute a single
 * additional TLBI;DSB sequence after any number of TLBIs are completed by DSB.
 */
static inline void __tlb_repeat_sync(void)
{
    asm_inline volatile (
        ALTERNATIVE(
            "nop; nop;",
            "tlbi vale2is, xzr;"
            "dsb  ish;",
            ARM64_WORKAROUND_REPEAT_TLBI,
            CONFIG_ARM64_WORKAROUND_REPEAT_TLBI)
        : : : "memory");
}

/*
 * Complete a broadcast TLBI sequence.
 *
 * The first DSB completes the TLBIs issued so far. For all relevant errata
 * it is then only necessary to execute a single additional TLBI;DSB sequence,
 * which __tlb_repeat_sync() does when the workaround is enabled.
 */
static inline void tlbi_complete_broadcast(void)
{
    dsb(ish);
    __tlb_repeat_sync();
    isb();
}

/*
 * TLBI IPAS2E1IS: invalidate the stage-2 entries of one IPA of the current
 * VMID, in the inner-shareable domain. The caller issues the barriers.
 */
static inline void tlbi_ipas2e1is(paddr_t ipa)
{
    asm_inline volatile(
        "tlbi ipas2e1is, %0"
        : : "r" (ipa >> PAGE_SHIFT) : "memory");
}

/* TLBI VMALLE1IS: invalidate the stage-1 entries of the current VMID. */
static inline void tlbi_vmalle1is(void)
{
    asm_inline volatile("tlbi vmalle1is" : : : "memory");
}

/*
 * Flush a range of IPA's mappings from the TLB of all processors in the
 * inner-shareable domain.
 *
 * A range of TLBI_MAX_PAGE_OPS pages or more is flushed with the whole
 * VMID. Each page of the range costs a broadcast TLBI, and the limit bounds
 * their number like MAX_DVM_OPS does in Linux. It is not a tuned value.
 */
static inline void flush_guest_tlb_range_ipa(paddr_t ipa, unsigned long size)
{
    unsigned long pages = size >> PAGE_SHIFT;
    paddr_t end = ipa + size;

    if ( pages >= TLBI_MAX_PAGE_OPS )
    {
        flush_guest_tlb();
        return;
    }

    /*
     * See Arm ARM (DDI 0487 M.d), D8.17.6.1 (Invalidating TLB entries from
     * stage 2 translations).
     */
    dsb(ishst); /* Ensure prior page-table updates have completed */
    for ( ; ipa < end; ipa += PAGE_SIZE )
    {
        /* Flush stage-2 TLBs for IPA address */
        tlbi_ipas2e1is(ipa);
    }

    /*
     * The stage-1 entries and walks that went through the removed stage-2
     * entries have to be invalidated too. The stage-2 invalidation has to be
     * complete first, or a walk on another CPU could still refill the TLBs
     * with stage-1 and the old stage-2 translation. Linux does the same (see
     * __kvm_tlb_flush_vmid_ipa()).
     */
    dsb(ish);
    tlbi_vmalle1is();

    tlbi_complete_broadcast();
}

#endif /* __ASM_ARM_ARM64_FLUSHTLB_H__ */
/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
