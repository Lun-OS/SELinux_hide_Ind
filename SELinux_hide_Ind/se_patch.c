/* se_patch: KP exported hotpatch() entry hook with static backup trampoline */
#include "sehide.h"
#include <hook.h>
#include <hotpatch.h>

#define SE_HOT_LDR_X17_8 0x58000051u
#define SE_HOT_BR_X17    0xd61f0220u

static int se_hot_need_bti(se_u32 first)
{
    return first == ARM64_PACIASP || first == ARM64_PACIBSP ||
           first == ARM64_BTI_C || first == ARM64_BTI_J ||
           first == ARM64_BTI_JC;
}

static int se_hot_put_abs(se_u32 *p, se_u64 dst)
{
    p[0] = SE_HOT_LDR_X17_8;
    p[1] = SE_HOT_BR_X17;
    p[2] = (se_u32)dst;
    p[3] = (se_u32)(dst >> 32);
    return 4;
}

static int se_hot_verify(void *base, const se_u32 *words, se_u32 n)
{
    se_u32 i;

    for (i = 0; i < n; i++) {
        se_u32 v = 0;

        if (se_kread(&v, (const se_u8 *)base + (se_ulong)i * 4u, 4) ||
            v != words[i])
            return -1;
    }
    return 0;
}

int se_hotpatch_hook(struct se_hot_hook *h, void *target, void *replace,
                     void **backup, se_u32 *tramp, se_u32 tramp_words,
                     const char *tag)
{
    se_u32 first = 0, entry[SE_HOT_PREFIX_MAX], orig[SE_HOT_PREFIX_MAX];
    se_u32 code[SE_HOT_TRAMP_N];
    void *addrs[SE_HOT_TRAMP_N];
    se_u32 i, n, bn;
    int rc;
    se_u64 back;

    if (!h || !target || !replace || !backup || !tramp ||
        tramp_words < SE_HOT_TRAMP_N)
        return -1;
    memset(h, 0, sizeof(*h));
    if (se_kread(&first, target, 4))
        return -2;

    i = 0;
    if (se_hot_need_bti(first))
        entry[i++] = ARM64_BTI_JC;
    i += (se_u32)se_hot_put_abs(&entry[i], (se_u64)(se_ulong)replace);
    n = i;

    for (i = 0; i < n; i++) {
        if (se_kread(&orig[i], (const se_u8 *)target + (se_ulong)i * 4u, 4))
            return -3;
        if (se_insn_pc_related(orig[i]))
            return -4;
    }

    bn = 0;
    code[bn++] = ARM64_BTI_JC;
    for (i = 0; i < n; i++)
        code[bn++] = orig[i];
    back = (se_u64)(se_ulong)target + (se_u64)n * 4u;
    bn += (se_u32)se_hot_put_abs(&code[bn], back);

    for (i = 0; i < bn; i++)
        addrs[i] = (se_u8 *)tramp + (se_ulong)i * 4u;
    rc = hotpatch(addrs, code, (int)bn);
    if (rc || se_hot_verify(tramp, code, bn))
        return -5;

    for (i = 0; i < n; i++)
        addrs[i] = (se_u8 *)target + (se_ulong)i * 4u;
    rc = hotpatch(addrs, entry, (int)n);
    if (rc || se_hot_verify(target, entry, n)) {
        for (i = 0; i < n; i++)
            addrs[i] = (se_u8 *)target + (se_ulong)i * 4u;
        (void)hotpatch(addrs, orig, (int)n);
        return -6;
    }

    h->target = (se_ulong)target;
    h->n = n;
    h->active = 1;
    for (i = 0; i < n; i++)
        h->saved[i] = orig[i];
    *backup = tramp;
    pr_info("sehide: %s installed via hotpatch (n=%u)\n", tag, n);
    return 0;
}

void se_hotpatch_unhook(struct se_hot_hook *h, const char *tag)
{
    void *addrs[SE_HOT_PREFIX_MAX];
    se_u32 i;
    int rc;

    if (!h || !h->active)
        return;
    for (i = 0; i < h->n; i++)
        addrs[i] = (se_u8 *)(se_ulong)h->target + (se_ulong)i * 4u;
    rc = hotpatch(addrs, h->saved, (int)h->n);
    if (rc || se_hot_verify((void *)(se_ulong)h->target, h->saved, h->n))
        pr_info("sehide: %s hotpatch restore failed\n", tag);
    else
        pr_info("sehide: %s hotpatch restored\n", tag);
    h->active = 0;
}
