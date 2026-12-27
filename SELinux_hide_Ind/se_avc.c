/* SPDX-License-Identifier: GPL-2.0-or-later */
/* se_avc: AVC decision from the copy policy and virtual file types. */
#include "sehide.h"

struct se_xperms {
    se_u16 len;
};

/* avd->flags bits (include/security.h, stable 4.19-6.18; NEVERAUDIT from 6.17) */
#define SE_AVD_PERMISSIVE   0x0001u
#define SE_AVD_NEVERAUDIT   0x0002u


#define SE_SCM_SZ     272u
#define SE_CLS_MAX    128u
#define SE_PERM_MAX   32u
#define SE_VTYPE_CTX  256u

static se_u16 g_cls_pol[SE_CLS_MAX];
static se_u32 g_perm_bit[SE_CLS_MAX][SE_PERM_MAX];
static se_u32 g_nperm_tab[SE_CLS_MAX];
static se_u8 g_cls_ok[SE_CLS_MAX];
static struct se_selinux_mapping g_map_ent[SE_CLS_MAX];
struct se_selinux_map g_se_map = { 0, 0, 0 };
static int g_tab_ready;
static unsigned long g_scm_addr;

static int g_avc_installed;
static int g_setsec_installed;
static int g_xperms_installed;
static void *g_orig_compute_av;
static void *g_orig_setsecurity;
static void *g_orig_xperms_decision;

int se_perm_tab_ready(void)
{
    return g_tab_ready;
}

int se_avc_ready(void)
{
    return g_avc_installed;
}

static int se_scm_verify(unsigned long addr)
{
    se_u64 np0 = 0, np1 = 0;
    char nb[16];

    if (!addr || (addr >> 48) != 0xffffull)
        return -2;
    if (se_kread(&np0, (void *)addr, 8) ||
        se_kread(&np1, (void *)(addr + SE_SCM_SZ), 8) ||
        !se_kptr_ok(np0) || !se_kptr_ok(np1))
        return -3;
    memset(nb, 0, sizeof(nb));
    if (se_kread(nb, (void *)(se_ulong)np0, sizeof(nb) - 1u) ||
        !se_streq(nb, "security"))
        return -4;
    memset(nb, 0, sizeof(nb));
    if (se_kread(nb, (void *)(se_ulong)np1, sizeof(nb) - 1u) ||
        !se_streq(nb, "process"))
        return -5;
    return 0;
}

static int se_scm_enum_cb(void *data, unsigned long addr)
{
    *(unsigned long *)data = addr;
    return 1;
}

static int se_scm_resolve(void)
{
    unsigned long addr;
    int rc;

    addr = p_secclass_map;
    rc = se_scm_verify(addr);
    if (!rc) {
        g_scm_addr = addr;
        return 0;
    }
    if (!p_ksym_each)
        return -6;
    addr = 0;
    ((int (*)(int (*)(void *, unsigned long), const char *, void *))
         p_ksym_each)(se_scm_enum_cb, "secclass_map", &addr);
    rc = se_scm_verify(addr);
    if (rc)
        return -7;
    g_scm_addr = addr;
    return 0;
}

int se_perm_tab_build(void)
{
    se_u32 tclass, ncls_ok = 0;
    int rc;

    g_tab_ready = 0;
    if (!L.ok || !L.copy)
        return -1;
    if (!p_str2cls || !p_str2av)
        return -2;

    rc = se_scm_resolve();
    if (rc)
        return rc;

    memset(g_cls_pol, 0, sizeof(g_cls_pol));
    memset(g_perm_bit, 0, sizeof(g_perm_bit));
    memset(g_nperm_tab, 0, sizeof(g_nperm_tab));
    memset(g_cls_ok, 0, sizeof(g_cls_ok));
    memset(g_map_ent, 0, sizeof(g_map_ent));

    for (tclass = 1; tclass < SE_CLS_MAX; tclass++) {
        se_u64 name_ptr = 0;
        char name[48];
        se_u32 cn = 0, i, j;
        unsigned long cls_pol;

        if (se_kread(&name_ptr, (void *)(g_scm_addr +
                     (unsigned long)(tclass - 1u) * SE_SCM_SZ), 8))
            break;
        if (!se_kptr_ok(name_ptr))
            break;

        memset(name, 0, sizeof(name));
        if (se_kread(name, (void *)name_ptr, sizeof(name) - 1u))
            break;
        while (cn < sizeof(name) - 1u && name[cn])
            cn++;
        if (!cn)                    /* 空串类：合法占位，num_perms=0 */
            continue;

        cls_pol = ((se_u16 (*)(void *, const char *))p_str2cls)(L.copy, name);
        if (!cls_pol)
            continue;
        g_cls_pol[tclass] = (se_u16)cls_pol;
        ncls_ok++;

        for (i = 0; i < SE_PERM_MAX; i++) {
            se_u64 perm_ptr = 0;
            char pname[40];
            se_u32 pn = 0;

            g_perm_bit[tclass][i] = 0;

            if (se_kread(&perm_ptr, (void *)(g_scm_addr +
                         (unsigned long)(tclass - 1u) * SE_SCM_SZ +
                         8u + 8u * i), 8))
                break;
            if (!se_kptr_ok(perm_ptr))
                break;
            memset(pname, 0, sizeof(pname));
            if (se_kread(pname, (void *)perm_ptr, sizeof(pname) - 1u))
                break;
            while (pn < sizeof(pname) - 1u && pname[pn])
                pn++;
            if (!pn)
                continue;

            g_perm_bit[tclass][i] =
                ((se_u32 (*)(void *, se_u16, const char *))p_str2av)
                    (L.copy, (se_u16)cls_pol, pname);
        }
        g_nperm_tab[tclass] = i;
        if (i > 0) {
            g_cls_ok[tclass] = 1;
            for (j = 0; j < i && j < SE_PERM_MAX; j++) {
                if (!g_perm_bit[tclass][j]) {
                    g_cls_ok[tclass] = 0;
                    break;
                }
            }
        }
    }
    /* 与 selinux_set_mapping 一致：mapping[tclass] 对应 classmap[tclass-1]，
     * map.size = classmap 条目数 + 1；term 退出时 tclass 即 size。 */
    g_se_map.size = (se_u16)tclass;
    g_se_map.mapping = g_map_ent;
    for (tclass = 1; tclass < SE_CLS_MAX &&
         tclass < (se_u32)g_se_map.size; tclass++) {
        se_u32 j;

        g_map_ent[tclass].value = g_cls_pol[tclass];
        g_map_ent[tclass].num_perms = g_nperm_tab[tclass];
        for (j = 0; j < g_nperm_tab[tclass] && j < 32u; j++)
            g_map_ent[tclass].perms[j] = g_perm_bit[tclass][j];
    }

    if (ncls_ok < 32u) {
        pr_info("sehide: perm tab build failed (cls_ok=%u)\n", ncls_ok);
        return -8;
    }

    g_tab_ready = 1;
    pr_info("sehide: perm tab built via kernel string_to_* (%u classes)\n",
            ncls_ok);
    return 0;
}

/*
 * Resolve one SID to a context valid in the copy policy.
 *
 * Stock SID (context.len == 0): return the live sidtab context pointer as-is,
 * exactly what native security_compute_av() hands to context_struct_compute_av;
 * the caller holds the RCU read lock, so no copy/memset is needed. Uninterpreted
 * SIDs (vtype force contexts) are parsed into scratch.
 */
static int se_resolve_sid(void *copy, se_u32 sid, void **ctx_out,
                          void *scratch, se_u32 *type_out, int *unint)
{
    se_u8 *ctx = scratch;
    se_u8 *raw;
    se_u64 ctxp = 0;
    se_u32 t, len;
    se_u64 strp = 0;
    char pbuf[SE_VTYPE_CTX];

    if (p_sidtab_entry_force) {
        se_u64 entry = ((se_u64 (*)(void *, se_u32))p_sidtab_entry_force)
            (L.sidtab, sid);

        if (!entry)
            return -1;
        /*
         * arm64: struct context contains pointers (alignment 8), so in
         * 5.6/5.7 { u32 sid; struct context context; } the 4 bytes after
         * sid are padding and context sits at +8; 5.8+ adds u32 hash and
         * context is still at +8. (4.19-5.5 use sidtab_search_force,
         * which returns the context pointer directly.)
         */
        ctxp = entry + 8u;
    } else if (p_sidtab_search_force) {
        ctxp = ((se_u64 (*)(void *, se_u32))p_sidtab_search_force)
            (L.sidtab, sid);
        if (!ctxp)
            return -1;
    } else {
        return -1;
    }

    raw = (se_u8 *)(se_ulong)ctxp;
    t = *(const volatile se_u32 *)(raw + 8);
    len = *(const volatile se_u32 *)(raw + 12);
    if (!len) {
        if (!t)
            return -1;
        *ctx_out = raw;
        *type_out = t;
        *unint = 0;
        return 0;
    }

    if (se_kread(&strp, (void *)(se_ulong)(ctxp + 64u), 8) ||
        !se_kptr_ok(strp))
        return -1;
    memset(pbuf, 0, sizeof(pbuf));
    if (se_kread(pbuf, (void *)(se_ulong)strp, sizeof(pbuf) - 1u))
        return -1;
    pbuf[sizeof(pbuf) - 1u] = 0;
    if (se_parse_ctx_at(copy, pbuf, ctx))
        return -1;
    t = *(const volatile se_u32 *)(ctx + 8);
    if (!t)
        return -1;
    *ctx_out = ctx;
    *type_out = t;
    *unint = 1;
    return 0;
}

int se_copy_resolve_sid(void *copy, se_u32 sid, void **ctx_out,
                        void *scratch, se_u32 *type_out, int *unint)
{
    return se_resolve_sid(copy, sid, ctx_out, scratch, type_out, unint);
}

static int se_hidden_pair(se_u32 st, int su, se_u32 tt, int tu)
{
    if (su || tu)
        return 1;
    if (L.su_type && (st == L.su_type || tt == L.su_type))
        return 1;
    if (g_comp_type && (st == g_comp_type || tt == g_comp_type))
        return 1;
    return 0;
}

static void se_apply_audit_mask(se_u32 ssid, se_u32 tsid,
                                struct se_avd *avd)
{
    void *sctx = 0, *tctx = 0;
    se_u8 sscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u8 tscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u32 st = 0, tt = 0;
    int su = 0, tu = 0;

    if (!avd || !L.ok || !L.copy)
        return;
    if (se_resolve_sid(L.copy, ssid, &sctx, sscratch, &st, &su) ||
        se_resolve_sid(L.copy, tsid, &tctx, tscratch, &tt, &tu))
        return;
    if (se_hidden_pair(st, su, tt, tu)) {
        avd->auditallow = 0;
        avd->auditdeny = 0;
    }
}

/*
 * Live policy sequence number. avc_insert() refuses every decision whose
 * avd->seqno < avc_cache.latest_notif (and pr_warn()s per check), and the
 * first policy load sets latest_granting/latest_notif to 1, so a constant 0
 * disables the AVC cache completely. avc_policy_seqno() returns latest_notif
 * (4.19-6.3 takes struct selinux_state *, 6.4+ takes none).
 */
static se_u32 se_live_seqno(void)
{
    if (p_avc_seqno) {
        if (kver >= SE_KVER_64)
            return ((se_u32 (*)(void))p_avc_seqno)();
        if (p_selinux_state)
            return ((se_u32 (*)(void *))p_avc_seqno)
                ((void *)(se_ulong)p_selinux_state);
    }
    return 0xffffffffu;
}

static void se_call_backup_av(void *state, se_u32 ssid, se_u32 tsid,
                              se_u16 tclass, struct se_avd *avd,
                              struct se_xperms *xp);

/*
 * 旧路径兜底：自算未就绪时，沿用内核 context_struct_compute_av 在副本上
 * 计算（仅降级用；正常路径不经过此处）。
 */
static int se_copy_av_legacy(void *copy, void *sctx, void *tctx,
                             se_u16 orig_tclass, se_u32 st, int su,
                             se_u32 tt, int tu, struct se_avd *avd,
                             struct se_xperms *xp)
{
    struct se_avd pavd;
    se_u32 allowed = 0, auditallow = 0, auditdeny = 0;
    se_u32 nperm, i;

    if (!g_tab_ready || !g_cls_ok[orig_tclass] || !p_compute_av)
        return 0;
    nperm = g_nperm_tab[orig_tclass];
    if (!nperm)
        return 0;

    memset(avd, 0, sizeof(*avd));
    avd->auditdeny = 0xffffffffu;
    avd->seqno = se_live_seqno();
    avd->flags = 0;
    if (xp)
        xp->len = 0;
    if (p_get_bit && L.perm) {
        if (((int (*)(void *, se_ulong))p_get_bit)
                ((se_u8 *)copy + L.perm, st))
            avd->flags |= SE_AVD_PERMISSIVE;
        if (kver >= SE_KVER_617 &&
            ((int (*)(void *, se_ulong))p_get_bit)
                ((se_u8 *)copy + L.perm + 16u, st))
            avd->flags |= SE_AVD_NEVERAUDIT;
    }
    if (avd->flags == (SE_AVD_PERMISSIVE | SE_AVD_NEVERAUDIT)) {
        avd->allowed = 0xffffffffu;
        avd->auditallow = 0;
        avd->auditdeny = 0;
        return 1;
    }

    memset(&pavd, 0, sizeof(pavd));
    pavd.auditdeny = 0xffffffffu;
    ((void (*)(void *, void *, void *, se_u32, void *, void *))p_compute_av)
        (copy, sctx, tctx, g_cls_pol[orig_tclass], &pavd, xp);

    for (i = 0; i < nperm && i < SE_PERM_MAX; i++) {
        se_u32 m = g_perm_bit[orig_tclass][i];

        if (pavd.allowed & m)
            allowed |= 1u << i;
        if (pavd.auditallow & m)
            auditallow |= 1u << i;
        if (pavd.auditdeny & m)
            auditdeny |= 1u << i;
    }
    for (i = nperm; i < SE_PERM_MAX; i++)
        auditdeny |= 1u << i;
    avd->allowed = allowed;
    avd->auditallow = auditallow;
    avd->auditdeny = auditdeny;
    if ((avd->flags & SE_AVD_NEVERAUDIT) || se_hidden_pair(st, su, tt, tu)) {
        avd->auditallow = 0;
        avd->auditdeny = 0;
    }
    return 1;
}

static int se_copy_av(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                      struct se_avd *avd, struct se_xperms *xp)
{
    void *copy;
    se_u32 st = 0, tt = 0;
    int su = 0, tu = 0;

    if (!L.ok || !avd)
        return 0;
    __asm__ __volatile__("dmb ishld" ::: "memory");
    copy = L.copy;
    if (!copy)
        return 0;

    /*
     * 主路径：原生 security_compute_av 逻辑复刻，只把策略来源换成副本。
     */
    if (se_compute_ready() && g_tab_ready && g_se_map.mapping) {
        if (se_compute_av_native(ssid, tsid, orig_tclass, avd, xp,
                                 se_live_seqno(), &st, &tt, &su, &tu)) {
            if ((avd->flags & SE_AVD_NEVERAUDIT) ||
                se_hidden_pair(st, su, tt, tu)) {
                avd->auditallow = 0;
                avd->auditdeny = 0;
            }
            return 1;
        }
    }

    /* 降级路径：保持既有兜底（自算未就绪/失败） */
    if (!orig_tclass || orig_tclass >= SE_CLS_MAX)
        return 0;
    {
        void *sctx = 0, *tctx = 0;
        se_u8 sscratch[SE_CTX_BUF] __attribute__((aligned(8)));
        se_u8 tscratch[SE_CTX_BUF] __attribute__((aligned(8)));

        if (se_resolve_sid(copy, ssid, &sctx, sscratch, &st, &su) ||
            se_resolve_sid(copy, tsid, &tctx, tscratch, &tt, &tu))
            return 0;

        if (kver >= SE_KVER_510 && kver < SE_KVER_64 && !su && !tu &&
            L.pdb_off) {
            se_u8 stbuf[SE_STATE_BUF] __attribute__((aligned(8)));
            void *pbase = (void *)((se_u8 *)copy - L.pdb_off);

            if (!se_native_state_make(pbase, stbuf)) {
                memset(avd, 0, sizeof(*avd));
                avd->auditdeny = 0xffffffffu;
                avd->seqno = se_live_seqno();
                avd->flags = 0;
                if (xp)
                    xp->len = 0;
                se_call_backup_av(stbuf, ssid, tsid, orig_tclass, avd, xp);
                avd->seqno = se_live_seqno();
                if ((avd->flags & SE_AVD_NEVERAUDIT) ||
                    se_hidden_pair(st, su, tt, tu)) {
                    avd->auditallow = 0;
                    avd->auditdeny = 0;
                }
                return 1;
            }
        }
        return se_copy_av_legacy(copy, sctx, tctx, orig_tclass, st, su, tt,
                                 tu, avd, xp);
    }
}

static void se_call_backup_av(void *state, se_u32 ssid, se_u32 tsid,
                              se_u16 tclass, struct se_avd *avd,
                              struct se_xperms *xp)
{
    if (kver >= SE_KVER_64)
        ((void (*)(se_u32, se_u32, se_u16, struct se_avd *,
                   struct se_xperms *))g_orig_compute_av)
            (ssid, tsid, tclass, avd, xp);
    else
        ((void (*)(void *, se_u32, se_u32, se_u16, struct se_avd *,
                   struct se_xperms *))g_orig_compute_av)
            (state, ssid, tsid, tclass, avd, xp);
}

static void se_compute_av_replace(void *a0, void *a1, void *a2, void *a3,
                                  void *a4, void *a5)
{
    void *state;
    se_u32 ssid, tsid;
    se_u16 tclass;
    struct se_avd *avd;
    struct se_xperms *xp;

    if (kver >= SE_KVER_64) {
        ssid = (se_u32)(se_ulong)a0;
        tsid = (se_u32)(se_ulong)a1;
        tclass = (se_u16)(se_ulong)a2;
        avd = (struct se_avd *)a3;
        xp = (struct se_xperms *)a4;
        state = 0;
    } else {
        state = a0;
        ssid = (se_u32)(se_ulong)a1;
        tsid = (se_u32)(se_ulong)a2;
        tclass = (se_u16)(se_ulong)a3;
        avd = (struct se_avd *)a4;
        xp = (struct se_xperms *)a5;
    }
    int rcu_locked = 0;

    if (!g_orig_compute_av)
        return;
    if (p_rcu_read_lock && p_rcu_read_unlock) {
        ((void (*)(void))p_rcu_read_lock)();
        rcu_locked = 1;
    }
    if (!se_copy_av(ssid, tsid, tclass, avd, xp)) {
        se_call_backup_av(state, ssid, tsid, tclass, avd, xp);
        se_apply_audit_mask(ssid, tsid, avd);
    }
    if (rcu_locked)
        ((void (*)(void))p_rcu_read_unlock)();
}

static void se_call_backup_xd(void *a0, void *a1, void *a2, void *a3,
                              void *a4, void *a5)
{
    void *fn = g_orig_xperms_decision;

    if (!fn)
        return;
    if (kver >= SE_KVER_613) {
        ((void (*)(se_u32, se_u32, se_u16, se_u8, se_u8, void *))fn)
            ((se_u32)(se_ulong)a0, (se_u32)(se_ulong)a1,
             (se_u16)(se_ulong)a2, (se_u8)(se_ulong)a3,
             (se_u8)(se_ulong)a4, a5);
    } else if (kver >= SE_KVER_64) {
        ((void (*)(se_u32, se_u32, se_u16, se_u8, void *))fn)
            ((se_u32)(se_ulong)a0, (se_u32)(se_ulong)a1,
             (se_u16)(se_ulong)a2, (se_u8)(se_ulong)a3, a4);
    } else {
        ((void (*)(void *, se_u32, se_u32, se_u16, se_u8, void *))fn)
            (a0, (se_u32)(se_ulong)a1, (se_u32)(se_ulong)a2,
             (se_u16)(se_ulong)a3, (se_u8)(se_ulong)a4, a5);
    }
}

static int se_copy_xperms(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                          se_u8 driver, void *xpermd, int has_base,
                          se_u8 base_perm)
{
    if (!L.ok || !xpermd)
        return 0;
    __asm__ __volatile__("dmb ishld" ::: "memory");
    if (!L.copy || !se_compute_ready() || !g_tab_ready || !g_se_map.mapping)
        return 0;
    return se_compute_xperms_native(ssid, tsid, orig_tclass, driver, has_base,
                                    base_perm, xpermd);
}

static void se_xperms_decision_replace(void *a0, void *a1, void *a2, void *a3,
                                       void *a4, void *a5)
{
    se_u32 ssid = 0, tsid = 0;
    se_u16 tclass = 0;
    se_u8 driver = 0, base = 0;
    void *xpermd = 0;
    int has_base = 0;
    int rcu_locked = 0;
    int done = 0;

    if (!g_orig_xperms_decision)
        return;
    if (kver >= SE_KVER_64) {
        ssid = (se_u32)(se_ulong)a0;
        tsid = (se_u32)(se_ulong)a1;
        tclass = (se_u16)(se_ulong)a2;
        driver = (se_u8)(se_ulong)a3;
        if (kver >= SE_KVER_613) {
            base = (se_u8)(se_ulong)a4;
            xpermd = a5;
            has_base = 1;
        } else {
            xpermd = a4;
        }
    } else {
        ssid = (se_u32)(se_ulong)a1;
        tsid = (se_u32)(se_ulong)a2;
        tclass = (se_u16)(se_ulong)a3;
        driver = (se_u8)(se_ulong)a4;
        xpermd = a5;
    }

    if (p_rcu_read_lock && p_rcu_read_unlock) {
        ((void (*)(void))p_rcu_read_lock)();
        rcu_locked = 1;
    }
    if (se_copy_xperms(ssid, tsid, tclass, driver, xpermd, has_base, base))
        done = 1;
    if (!done)
        se_call_backup_xd(a0, a1, a2, a3, a4, a5);
    if (rcu_locked)
        ((void (*)(void))p_rcu_read_unlock)();
}

static int se_vtype_ctx(const char *value, se_ulong size)
{
    char buf[SE_VTYPE_CTX];
    se_u32 n = 0, c1 = 0, c2 = 0, c3 = 0, i, ncolon = 0;
    se_u32 ts, te, tlen, v = 0;

    if (!value || size < 8u || size >= SE_VTYPE_CTX)
        return 0;
    memset(buf, 0, sizeof(buf));
    if (se_kread(buf, value, size))
        return 0;
    buf[sizeof(buf) - 1u] = 0;
    while (buf[n])
        n++;
    for (i = 0; i < n; i++) {
        if (buf[i] == ':') {
            ncolon++;
            if (ncolon == 1) c1 = i;
            else if (ncolon == 2) c2 = i;
            else if (ncolon == 3) c3 = i;
        }
    }
    if (ncolon < 2u)
        return 0;
    if (c2 - (c1 + 1u) != 8u || !se_memeq(buf + c1 + 1u, "object_r", 8u))
        return 0;
    ts = c2 + 1u;
    te = c3 > ts ? c3 : n;
    tlen = te - ts;
    if (!tlen || tlen >= 64u)
        return 0;
    {
        char tname[64];

        memset(tname, 0, sizeof(tname));
        memcpy(tname, buf + ts, tlen);
        if (se_type_val_at(L.copy, tname, &v) != 0)
            return 0;
        if (se_type_val_at(L.pdb, tname, &v) == 0)
            return 0;
    }
    return 1;
}

static int se_cap_mac_admin(void)
{
    if (!p_capable)
        return 0;
    return ((int (*)(int))p_capable)(33) ? 1 : 0;
}

static int se_call_ctx_to_sid_force(const void *value, se_ulong size,
                                    se_u32 *sid)
{
    if (!p_ctx_to_sid_force)
        return -1;
    if (kver >= SE_KVER_64)
        return ((int (*)(const char *, se_u32, se_u32 *))p_ctx_to_sid_force)
            ((const char *)value, (se_u32)size, sid);
    if (!p_selinux_state)
        return -1;
    return ((int (*)(void *, const char *, se_u32, se_u32 *))
            p_ctx_to_sid_force)((void *)(se_ulong)p_selinux_state,
                                (const char *)value, (se_u32)size, sid);
}

static int g_vtype_off_ok;
static int g_inode_isec_off = -1;
static int g_inode_mode_off = -1;
static int g_isec_sid_off = -1;
static int g_isec_sclass_off = -1;
static int g_isec_init_off = -1;
static int g_lbs_inode_val;

static void se_vtype_off_init(void)
{
    unsigned long a_avail = symbol_lookup_name("kp_btf_available");
    unsigned long a_off = symbol_lookup_name("kp_btf_member_offset");
    long o;

    g_vtype_off_ok = 0;
    if (!a_avail || !a_off || !((int (*)(void))a_avail)())
        return;
    o = ((long (*)(const char *, const char *))a_off)("inode", "i_security");
    if (o < 0 || o > 0x7fff) return;
    g_inode_isec_off = (int)o;
    o = ((long (*)(const char *, const char *))a_off)("inode", "i_mode");
    if (o < 0 || o > 0x7fff) return;
    g_inode_mode_off = (int)o;
    o = ((long (*)(const char *, const char *))a_off)
        ("inode_security_struct", "sid");
    if (o < 0 || o > 0x7fff) return;
    g_isec_sid_off = (int)o;
    o = ((long (*)(const char *, const char *))a_off)
        ("inode_security_struct", "sclass");
    if (o < 0 || o > 0x7fff) return;
    g_isec_sclass_off = (int)o;
    o = ((long (*)(const char *, const char *))a_off)
        ("inode_security_struct", "initialized");
    if (o < 0 || o > 0x7fff) return;
    g_isec_init_off = (int)o;
    g_lbs_inode_val = 0;
    if (p_blob_sizes) {
        o = ((long (*)(const char *, const char *))a_off)
            ("lsm_blob_sizes", "lbs_inode");
        if (o >= 0) {
            int v = 0;

            if (!se_kread(&v, (void *)(p_blob_sizes + (unsigned long)o), 4))
                g_lbs_inode_val = v;
        }
    }
    g_vtype_off_ok = 1;
}

static se_u16 se_mode_to_sclass(se_u16 mode)
{
    const char *cname = "file";
    se_u32 i;

    switch (mode & 0170000u) {
    case 0140000u: cname = "sock_file"; break;
    case 0120000u: cname = "lnk_file"; break;
    case 0100000u: cname = "file"; break;
    case 0060000u: cname = "blk_file"; break;
    case 0040000u: cname = "dir"; break;
    case 0020000u: cname = "chr_file"; break;
    case 0010000u: cname = "fifo_file"; break;
    default: cname = "file"; break;
    }
    if (!g_scm_addr)
        return 0;
    for (i = 0; i < 256u; i++) {
        se_u64 np = 0;
        char nb[32];

        if (se_kread(&np, (void *)(g_scm_addr + (unsigned long)i * SE_SCM_SZ), 8))
            break;
        if (!se_kptr_ok(np))
            break;
        memset(nb, 0, sizeof(nb));
        if (se_kread(nb, (void *)(se_ulong)np, sizeof(nb) - 1u))
            break;
        if (se_streq(nb, cname))
            return (se_u16)(i + 1u);
    }
    return 0;
}

static int se_setsecurity_replace(void *inode, const char *name,
                                  const void *value, se_ulong size, int flags)
{
    int rc;
    se_u32 newsid = 0;
    se_u64 blob = 0;
    se_u16 mode = 0, sc = 0;
    se_u8 *isec;

    if (!g_orig_setsecurity)
        return -1;
    rc = ((int (*)(void *, const char *, const void *, se_ulong, int))
          g_orig_setsecurity)(inode, name, value, size, flags);
    if (rc != -22)
        return rc;
    if (!g_vtype_off_ok || !g_orig_compute_av || !L.ok || !L.copy || !L.pdb)
        return rc;
    if (!inode || !name || !value || !size || !se_streq(name, "selinux"))
        return rc;
    if (!se_cap_mac_admin())
        return rc;
    if (!se_vtype_ctx((const char *)value, size))
        return rc;
    if (se_call_ctx_to_sid_force(value, size, &newsid) || !newsid)
        return rc;
    if (se_kread(&blob, (se_u8 *)inode + g_inode_isec_off, 8) ||
        !blob || !se_kptr_ok(blob))
        return rc;
    isec = (se_u8 *)(se_ulong)blob + g_lbs_inode_val;
    if (!se_kread(&mode, (se_u8 *)inode + g_inode_mode_off, 2)) {
        sc = se_mode_to_sclass(mode);
        if (sc)
            *(volatile se_u16 *)(isec + g_isec_sclass_off) = sc;
    }
    *(volatile se_u32 *)(isec + g_isec_sid_off) = newsid;
    __asm__ __volatile__("dsb ish" ::: "memory");
    *(volatile se_u8 *)(isec + g_isec_init_off) = 1;
    __asm__ __volatile__("dsb ish" ::: "memory");
    return 0;
}

int se_avc_install(void)
{
    int rc;

    if (g_avc_installed)
        return 0;
    if (!p_security_compute_av || !p_kp_hook || !p_kp_unhook)
        return -1;
    g_orig_compute_av = 0;
    rc = ((int (*)(void *, void *, void **))p_kp_hook)
        ((void *)(se_ulong)p_security_compute_av,
         (void *)se_compute_av_replace, &g_orig_compute_av);
    if (rc || !g_orig_compute_av) {
        pr_info("sehide: avc compute hook failed rc=%d\n", rc);
        return -1;
    }
    g_avc_installed = 1;

    se_vtype_off_init();
    if (p_sel_inode_setsecurity && g_vtype_off_ok) {
        g_orig_setsecurity = 0;
        rc = ((int (*)(void *, void *, void **))p_kp_hook)
            ((void *)(se_ulong)p_sel_inode_setsecurity,
             (void *)se_setsecurity_replace, &g_orig_setsecurity);
        if (!rc && g_orig_setsecurity)
            g_setsec_installed = 1;
        else
            pr_info("sehide: vtype setsecurity hook failed rc=%d\n", rc);
    } else {
        pr_info("sehide: vtype hook skipped (sym=%016lx off=%d)\n",
                p_sel_inode_setsecurity, g_vtype_off_ok);
    }

    if (p_sec_xperms_decision && p_kp_hook) {
        g_orig_xperms_decision = 0;
        rc = ((int (*)(void *, void *, void **))p_kp_hook)
            ((void *)(se_ulong)p_sec_xperms_decision,
             (void *)se_xperms_decision_replace, &g_orig_xperms_decision);
        if (!rc && g_orig_xperms_decision)
            g_xperms_installed = 1;
        else
            pr_info("sehide: avc xperms hook failed rc=%d\n", rc);
    } else {
        pr_info("sehide: avc xperms hook skipped (sym=%016lx)\n",
                p_sec_xperms_decision);
    }

    se_avc_flush_after_recal();
    pr_info("sehide: avc hook on compute=%016lx setsec=%d xperms=%d\n",
            p_security_compute_av, g_setsec_installed, g_xperms_installed);
    return 0;
}

void se_avc_uninstall(void)
{
    if (g_xperms_installed && p_kp_unhook && p_sec_xperms_decision) {
        ((void (*)(void *))p_kp_unhook)((void *)(se_ulong)p_sec_xperms_decision);
        g_xperms_installed = 0;
    }
    if (g_setsec_installed && p_kp_unhook && p_sel_inode_setsecurity) {
        ((void (*)(void *))p_kp_unhook)((void *)(se_ulong)p_sel_inode_setsecurity);
        g_setsec_installed = 0;
    }
    if (g_avc_installed && p_kp_unhook && p_security_compute_av) {
        ((void (*)(void *))p_kp_unhook)((void *)(se_ulong)p_security_compute_av);
        g_avc_installed = 0;
    }
    if (p_avc_reset)
        se_avc_flush_after_recal();
    pr_info("sehide: avc hook off\n");
}
