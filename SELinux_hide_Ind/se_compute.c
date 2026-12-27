/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * se_compute：按多版本内核原生 MAC 判定代码复刻，仅将策略来源改为副本
 * policydb（L.copy）与副本策略容器；算法/调用顺序/约束/审计保持原生形态。
 *
 * 原生 non-static 辅助函数直接调用内核符号（avtab/cond/ebitmap/xperms）；
 * 原生 static 函数按各版本源码形态复刻。
 */
#include "sehide.h"

#define SE_AVTAB_ALLOWED           0x0001u
#define SE_AVTAB_AUDITALLOW        0x0002u
#define SE_AVTAB_AUDITDENY         0x0004u
#define SE_AVTAB_AV                0x0007u
#define SE_AVTAB_XPERMS            0x0700u
#define SE_AVTAB_AV_XPERMS         (SE_AVTAB_AV | SE_AVTAB_XPERMS)
#define SE_AVD_FLAGS_PERMISSIVE    0x0001u
#define SE_AVD_FLAGS_NEVERAUDIT    0x0002u

#define SE_CEXPR_NOT      1u
#define SE_CEXPR_AND      2u
#define SE_CEXPR_OR       3u
#define SE_CEXPR_ATTR     4u
#define SE_CEXPR_NAMES    5u
#define SE_CEXPR_USER     1u
#define SE_CEXPR_ROLE     2u
#define SE_CEXPR_TYPE     4u
#define SE_CEXPR_TARGET   8u
#define SE_CEXPR_XTARGET  16u
#define SE_CEXPR_L1L2     32u
#define SE_CEXPR_L1H2     64u
#define SE_CEXPR_H1L2     128u
#define SE_CEXPR_H1H2     256u
#define SE_CEXPR_L1H1     512u
#define SE_CEXPR_L2H2     1024u
#define SE_CEXPR_EQ       1u
#define SE_CEXPR_NEQ      2u
#define SE_CEXPR_DOM      3u
#define SE_CEXPR_DOMBY    4u
#define SE_CEXPR_INCOMP   5u
#define SE_CEXPR_MAXDEPTH 5

#define SE_EB_UNITS       6u
#define SE_EB_UNIT_BITS   64u
#define SE_EB_SIZE        (SE_EB_UNITS * SE_EB_UNIT_BITS)
#define SE_EB_HB_OFF      8u
#define SE_EB_NEXT_OFF    0u
#define SE_EB_MAPS_OFF    8u
#define SE_EB_START_OFF   56u
#define SE_CD_CONSTRAINTS_BASE 24u
#define SE_CHAIN_MAX      1024u
#define SE_AUDIT_SELINUX_ERR 1406
#define SE_SYM_CLASSES    1u

typedef se_u32 se_ld32_t __attribute__((may_alias));
typedef se_u64 se_ld64_t __attribute__((may_alias));
typedef void *se_ldp_t __attribute__((may_alias));

static inline se_u32 se_ld32(const void *p)
{
    return *(const se_ld32_t *)p;
}

static inline se_u64 se_ld64(const void *p)
{
    return *(const se_ld64_t *)p;
}

static inline void *se_ldp(const void *p)
{
    return *(se_ldp_t const *)p;
}

struct se_eb_node {
    struct se_eb_node *next;
    se_u64 maps[SE_EB_UNITS];
    se_u32 startbit;
};

struct se_ebmap {
    struct se_eb_node *node;
    se_u32 highbit;
};

struct se_av_key {
    se_u16 source_type;
    se_u16 target_type;
    se_u16 target_class;
    se_u16 specified;
};

struct se_av_datum {
    union {
        se_u32 data;
        void *xperms;
    } u;
};

struct se_av_node {
    struct se_av_key key;
    struct se_av_datum datum;
    struct se_av_node *next;
};

struct se_mls_level {
    se_u32 sens;
    se_u32 pad;
    struct se_ebmap cat;
};

struct se_mls_range {
    struct se_mls_level level[2];
};

struct se_context0 {
    se_u32 user;
    se_u32 role;
    se_u32 type;
    se_u32 len;
    struct se_mls_range range;
    void *str;
};

struct se_cexpr {
    se_u32 expr_type;
    se_u32 attr;
    se_u32 op;
    se_u32 pad;
    struct se_ebmap names;
    void *type_names;
    struct se_cexpr *next;
};

struct se_cnode {
    se_u32 permissions;
    se_u32 pad;
    struct se_cexpr *expr;
    struct se_cnode *next;
};

struct se_role_datum {
    se_u32 value;
    se_u32 bounds;
    struct se_ebmap dominates;
    struct se_ebmap types;
};

struct se_role_allow {
    se_u32 role;
    se_u32 new_role;
    struct se_role_allow *next;
};

struct se_type_datum {
    se_u32 value;
    se_u32 bounds;
    se_u8 primary;
    se_u8 attribute;
};

struct se_class_datum {
    se_u32 value;
    se_u32 pad0;
    void *comkey;
    void *comdatum;
};

struct se_perm_datum {
    se_u32 value;
};

struct se_xd {
    se_u8 used;
    se_u8 driver;
    se_u8 base_perm;
    se_u8 pad[5];
    se_u32 *allowed;
    se_u32 *auditallow;
    se_u32 *dontaudit;
};

struct se_comp {
    int ok;
    se_u32 cond_avtab_off;
    se_u32 role_allow_off;
    se_u32 attr_map_off;
    se_u32 class_arr_off;
    se_u32 role_arr_off;
    se_u32 type_arr_off;
    se_u32 constraints_off;
    se_u32 names_off;
    se_u32 ncls;
    se_u32 ntyp;
    se_u32 nroles;
    se_u32 proc_class;
    se_u32 proc_trans_perms;
    int type_flex;
    int attr_flex;
    int symtab_ptr;       /* <=5.7 symtab.table 为指针形态 */
    int xperms_full;      /* >=6.13 memset(xperms,0,sizeof) */
    int neveraudit;       /* >=6.17 neveraudit 标志/双命中 */
    int warn_ratelimited; /* >=6.10 pr_warn_ratelimited */
    se_u32 pdb_lim;
};

static struct se_comp C;

int se_compute_ready(void)
{
    return C.ok;
}

static inline void se_zero_u32(se_u32 *p, se_u32 n)
{
    while (n--)
        *p++ = 0;
}

static inline void se_fill_ff(se_u32 *p, se_u32 n)
{
    while (n--)
        *p++ = 0xffffffffu;
}

/* ---------------- 原生 ebitmap 正位迭代（内联，与内核 ebitmap.h 一致） ---------------- */

static inline se_u32 se_ctz64(se_u64 m)
{
    return (se_u32)__builtin_ctzll(m);
}

static inline se_u32 se_find_first_bit(const se_u64 *maps)
{
    se_u32 i;

    for (i = 0; i < SE_EB_UNITS; i++) {
        if (maps[i])
            return (i << 6) + se_ctz64(maps[i]);
    }
    return SE_EB_SIZE;
}

static inline se_u32 se_find_next_bit(const se_u64 *maps, se_u32 bit)
{
    se_u32 w, b;
    se_u64 m;

    if (bit >= SE_EB_SIZE)
        return SE_EB_SIZE;
    w = bit >> 6;
    b = bit & 63u;
    m = maps[w];
    if (b)
        m &= (~0ull << b);
    if (m)
        return (w << 6) + se_ctz64(m);
    for (w++; w < SE_EB_UNITS; w++) {
        if (maps[w])
            return (w << 6) + se_ctz64(maps[w]);
    }
    return SE_EB_SIZE;
}

static inline se_u32 ebitmap_start_positive(const struct se_ebmap *e,
                                            const struct se_eb_node **n)
{
    se_u32 ofs;

    for (*n = e->node; *n; *n = (*n)->next) {
        ofs = se_find_first_bit((*n)->maps);
        if (ofs < SE_EB_SIZE)
            return (*n)->startbit + ofs;
    }
    return e->highbit;
}

static inline se_u32 ebitmap_next_positive(const struct se_ebmap *e,
                                           const struct se_eb_node **n,
                                           se_u32 bit)
{
    se_u32 ofs = se_find_next_bit((*n)->maps, bit - (*n)->startbit + 1u);

    if (ofs < SE_EB_SIZE)
        return ofs + (*n)->startbit;
    for (*n = (*n)->next; *n; *n = (*n)->next) {
        ofs = se_find_first_bit((*n)->maps);
        if (ofs < SE_EB_SIZE)
            return ofs + (*n)->startbit;
    }
    return e->highbit;
}

#define ebitmap_length(e) ((e)->highbit)
#define ebitmap_for_each_positive_bit(e, n, bit) \
    for (bit = ebitmap_start_positive(e, &n); \
         bit < ebitmap_length(e); \
         bit = ebitmap_next_positive(e, &n, bit))

/* 原生 ebitmap 全局函数调用（内核符号） */
static inline int eb_get_bit(const struct se_ebmap *e, se_u64 bit)
{
    return ((int (*)(void *, se_u64))p_get_bit)((void *)e, bit);
}

/* 副本构造期直接读 ebitmap（不依赖 p_get_bit 已解析） */
static int se_eb_bit_raw(const struct se_ebmap *e, se_u64 bit)
{
    const struct se_eb_node *n = e ? e->node : 0;
    se_u32 guard = 0;

    while (n && ++guard <= 65536u) {
        se_u32 off;

        if (bit < n->startbit)
            break;
        off = (se_u32)(bit - n->startbit);
        if (off < SE_EB_SIZE)
            return (int)((n->maps[off >> 6] >> (off & 63u)) & 1ull);
        n = n->next;
    }
    return 0;
}

static inline int eb_equal(const struct se_ebmap *e1, const struct se_ebmap *e2)
{
    return ((int (*)(void *, void *))p_eb_equal)((void *)e1, (void *)e2);
}

static inline int eb_contains(const struct se_ebmap *e1,
                              const struct se_ebmap *e2, se_u32 last)
{
    return ((int (*)(void *, void *, se_u32))p_eb_contains)
        ((void *)e1, (void *)e2, last);
}

static inline int mls_level_eq(const struct se_mls_level *l1,
                               const struct se_mls_level *l2)
{
    return l1->sens == l2->sens && eb_equal(&l1->cat, &l2->cat);
}

static inline int mls_level_dom(const struct se_mls_level *l1,
                                const struct se_mls_level *l2)
{
    return l1->sens >= l2->sens && eb_contains(&l1->cat, &l2->cat, 0u);
}

#define mls_level_incomp(l1, l2) \
    (!mls_level_dom((l1), (l2)) && !mls_level_dom((l2), (l1)))

/* ---------------- policydb 只读访问（偏移由运行期标定） ---------------- */

static inline int pdb_allow_unknown(void *policydb)
{
    return (int)((se_ld32((const se_u8 *)policydb + L.lenoff + 12u) >> 1) & 1u);
}

static inline struct se_class_datum *pd_class_datum(void *policydb, se_u32 tclass)
{
    const void *const *arr;

    if (!tclass || tclass > C.ncls)
        return 0;
    arr = (const void *const *)se_ldp((const se_u8 *)policydb + C.class_arr_off);
    return arr ? (struct se_class_datum *)arr[tclass - 1u] : 0;
}

static inline struct se_ebmap *pd_attr_map(void *policydb, se_u32 type)
{
    if (!type || type > C.ntyp)
        return 0;
    if (!C.attr_flex) {
        struct se_ebmap *arr =
            (struct se_ebmap *)se_ldp((const se_u8 *)policydb + C.attr_map_off);

        return arr ? &arr[type - 1u] : 0;
    }
    if (p_flex_get) {
        void *arr = se_ldp((const se_u8 *)policydb + C.attr_map_off);

        if (!arr)
            return 0;
        return (struct se_ebmap *)
            ((void *(*)(void *, se_u32))p_flex_get)(arr, type - 1u);
    }
    return 0;
}

static inline struct se_type_datum *pd_type_datum(void *policydb, se_u32 type)
{
    if (!type || type > C.ntyp)
        return 0;
    if (!C.type_flex) {
        struct se_type_datum *const *arr =
            (struct se_type_datum *const *)
            se_ldp((const se_u8 *)policydb + C.type_arr_off);

        return arr ? arr[type - 1u] : 0;
    }
    if (p_flex_get) {
        void *arr = se_ldp((const se_u8 *)policydb + C.type_arr_off);
        void *slot;

        if (!arr)
            return 0;
        slot = ((void *(*)(void *, se_u32))p_flex_get)(arr, type - 1u);
        return slot ? *(struct se_type_datum *const *)slot : 0;
    }
    return 0;
}

static inline struct se_role_datum *pd_role_datum(void *policydb, se_u32 role)
{
    struct se_role_datum *const *arr;

    if (!role || role > C.nroles)
        return 0;
    arr = (struct se_role_datum *const *)
        se_ldp((const se_u8 *)policydb + C.role_arr_off);
    return arr ? arr[role - 1u] : 0;
}

static inline void *pd_avtab(void *policydb)
{
    return (se_u8 *)policydb + L.avtab_off;
}

static inline void *pd_cond_avtab(void *policydb)
{
    return (se_u8 *)policydb + C.cond_avtab_off;
}

static inline char *pd_sym_name(void *policydb, se_u32 sym, se_u32 idx)
{
    void *slot = se_ldp((const se_u8 *)policydb + C.names_off + sym * 8u);

    if (!slot)
        return 0;
    if (C.type_flex) {          /* 4.19~5.0 sym_val_to_name 为 flex_array */
        void *ep;

        if (!p_flex_get)
            return 0;
        ep = ((void *(*)(void *, se_u32))p_flex_get)(slot, idx);
        return ep ? *(char **)ep : 0;
    }
    return ((char **)slot)[idx];
}

static inline void *pd_symtab_hashtab(void *symtab)
{
    return C.symtab_ptr ? se_ldp(symtab) : symtab;
}

/* ---------------- 原生约束求值（constraint_expr_eval 逐字复刻） ---------------- */

static int se_constraint_expr_eval(void *policydb,
                                   const struct se_context0 *scontext,
                                   const struct se_context0 *tcontext,
                                   const struct se_context0 *xcontext,
                                   const struct se_cexpr *cexpr)
{
    se_u32 val1, val2;
    const struct se_context0 *c;
    struct se_role_datum *r1, *r2;
    const struct se_mls_level *l1, *l2;
    const struct se_cexpr *e;
    int s[SE_CEXPR_MAXDEPTH];
    int sp = -1;

    for (e = cexpr; e; e = e->next) {
        switch (e->expr_type) {
        case SE_CEXPR_NOT:
            if (sp < 0)
                return 0;       /* BUG_ON 防御 */
            s[sp] = !s[sp];
            break;
        case SE_CEXPR_AND:
            if (sp < 1)
                return 0;
            sp--;
            s[sp] &= s[sp + 1];
            break;
        case SE_CEXPR_OR:
            if (sp < 1)
                return 0;
            sp--;
            s[sp] |= s[sp + 1];
            break;
        case SE_CEXPR_ATTR:
            if (sp == (SE_CEXPR_MAXDEPTH - 1))
                return 0;
            switch (e->attr) {
            case SE_CEXPR_USER:
                val1 = scontext->user;
                val2 = tcontext->user;
                break;
            case SE_CEXPR_TYPE:
                val1 = scontext->type;
                val2 = tcontext->type;
                break;
            case SE_CEXPR_ROLE:
                val1 = scontext->role;
                val2 = tcontext->role;
                r1 = pd_role_datum(policydb, val1);
                r2 = pd_role_datum(policydb, val2);
                if (!r1 || !r2)
                    return 0;
                switch (e->op) {
                case SE_CEXPR_DOM:
                    s[++sp] = eb_get_bit(&r1->dominates, val2 - 1u);
                    continue;
                case SE_CEXPR_DOMBY:
                    s[++sp] = eb_get_bit(&r2->dominates, val1 - 1u);
                    continue;
                case SE_CEXPR_INCOMP:
                    s[++sp] = (!eb_get_bit(&r1->dominates, val2 - 1u) &&
                               !eb_get_bit(&r2->dominates, val1 - 1u));
                    continue;
                default:
                    break;
                }
                break;
            case SE_CEXPR_L1L2:
                l1 = &scontext->range.level[0];
                l2 = &tcontext->range.level[0];
                goto mls_ops;
            case SE_CEXPR_L1H2:
                l1 = &scontext->range.level[0];
                l2 = &tcontext->range.level[1];
                goto mls_ops;
            case SE_CEXPR_H1L2:
                l1 = &scontext->range.level[1];
                l2 = &tcontext->range.level[0];
                goto mls_ops;
            case SE_CEXPR_H1H2:
                l1 = &scontext->range.level[1];
                l2 = &tcontext->range.level[1];
                goto mls_ops;
            case SE_CEXPR_L1H1:
                l1 = &scontext->range.level[0];
                l2 = &scontext->range.level[1];
                goto mls_ops;
            case SE_CEXPR_L2H2:
                l1 = &tcontext->range.level[0];
                l2 = &tcontext->range.level[1];
                goto mls_ops;
mls_ops:
                switch (e->op) {
                case SE_CEXPR_EQ:
                    s[++sp] = mls_level_eq(l1, l2);
                    continue;
                case SE_CEXPR_NEQ:
                    s[++sp] = !mls_level_eq(l1, l2);
                    continue;
                case SE_CEXPR_DOM:
                    s[++sp] = mls_level_dom(l1, l2);
                    continue;
                case SE_CEXPR_DOMBY:
                    s[++sp] = mls_level_dom(l2, l1);
                    continue;
                case SE_CEXPR_INCOMP:
                    s[++sp] = mls_level_incomp(l2, l1);
                    continue;
                default:
                    return 0;   /* BUG(); return 0; */
                }
                break;
            default:
                return 0;
            }
            switch (e->op) {
            case SE_CEXPR_EQ:
                s[++sp] = (val1 == val2);
                break;
            case SE_CEXPR_NEQ:
                s[++sp] = (val1 != val2);
                break;
            default:
                return 0;
            }
            break;
        case SE_CEXPR_NAMES:
            if (sp == (SE_CEXPR_MAXDEPTH - 1))
                return 0;
            c = scontext;
            if (e->attr & SE_CEXPR_TARGET) {
                c = tcontext;
            } else if (e->attr & SE_CEXPR_XTARGET) {
                c = xcontext;
                if (!c)
                    return 0;
            }
            if (e->attr & SE_CEXPR_USER)
                val1 = c->user;
            else if (e->attr & SE_CEXPR_ROLE)
                val1 = c->role;
            else if (e->attr & SE_CEXPR_TYPE)
                val1 = c->type;
            else
                return 0;
            switch (e->op) {
            case SE_CEXPR_EQ:
                s[++sp] = eb_get_bit(&e->names, val1 - 1u);
                break;
            case SE_CEXPR_NEQ:
                s[++sp] = !eb_get_bit(&e->names, val1 - 1u);
                break;
            default:
                return 0;
            }
            break;
        default:
            return 0;
        }
    }
    if (sp != 0)
        return 0;
    return s[0];
}

/* ---------------- 原生 dump_masked_av / bounds ---------------- */

static int dump_masked_av_helper(void *k, void *d, void *args)
{
    struct se_perm_datum *pdatum = (struct se_perm_datum *)d;
    char **permission_names = (char **)args;

    if (pdatum->value < 1u || pdatum->value > 32u)
        return 0;
    permission_names[pdatum->value - 1u] = (char *)k;
    return 0;
}

static void security_dump_masked_av(void *policydb,
                                    const struct se_context0 *scontext,
                                    const struct se_context0 *tcontext,
                                    se_u16 tclass, se_u32 permissions,
                                    const char *reason)
{
    struct se_class_datum *tclass_dat;
    void *common_dat;
    void *ab;
    char *tclass_name;
    char *scontext_name = 0;
    char *tcontext_name = 0;
    char *permission_names[32];
    int index;
    se_u32 length;
    int need_comma = 0;

    if (!permissions)
        return;
    if (!p_hashtab_map || !p_ctx_to_str || !p_kfree)
        return;
    tclass_name = pd_sym_name(policydb, SE_SYM_CLASSES, (se_u32)tclass - 1u);
    tclass_dat = pd_class_datum(policydb, tclass);
    if (!tclass_dat || !tclass_name)
        return;
    common_dat = tclass_dat->comdatum;
    se_zero_u32((se_u32 *)permission_names, 64u); /* 32 个 char* = 256B */

    if (common_dat &&
        ((int (*)(void *, void *, void *))p_hashtab_map)
            (pd_symtab_hashtab((se_u8 *)common_dat + 8u),
             (void *)dump_masked_av_helper, permission_names) < 0)
        goto out;
    if (((int (*)(void *, void *, void *))p_hashtab_map)
            (pd_symtab_hashtab((se_u8 *)tclass_dat + 24u),
             (void *)dump_masked_av_helper, permission_names) < 0)
        goto out;
    if (((int (*)(void *, void *, char **, se_u32 *))p_ctx_to_str)
            (policydb, (void *)scontext, &scontext_name, &length) < 0)
        goto out;
    if (((int (*)(void *, void *, char **, se_u32 *))p_ctx_to_str)
            (policydb, (void *)tcontext, &tcontext_name, &length) < 0)
        goto out;
    if (!p_audit_start || !p_audit_format || !p_audit_end)
        goto out;
    ab = ((void *(*)(void *, se_u32, int))p_audit_start)
        (0, 0x20u, SE_AUDIT_SELINUX_ERR);
    if (!ab)
        goto out;
    ((void (*)(void *, const char *, ...))p_audit_format)
        (ab, "op=security_compute_av reason=%s scontext=%s tcontext=%s tclass=%s perms=",
         reason, scontext_name, tcontext_name, tclass_name);
    for (index = 0; index < 32; index++) {
        se_u32 mask = 1u << index;

        if ((mask & permissions) == 0)
            continue;
        ((void (*)(void *, const char *, ...))p_audit_format)
            (ab, "%s%s", need_comma ? "," : "",
             permission_names[index] ? permission_names[index] : "????");
        need_comma = 1;
    }
    ((void (*)(void *))p_audit_end)(ab);
out:
    if (tcontext_name)
        ((void (*)(const void *))p_kfree)(tcontext_name);
    if (scontext_name)
        ((void (*)(const void *))p_kfree)(scontext_name);
}

static void type_attribute_bounds_av(void *policydb,
                                     const struct se_context0 *scontext,
                                     const struct se_context0 *tcontext,
                                     se_u16 tclass, struct se_avd *avd);

static void context_struct_compute_av(void *policydb,
                                      const struct se_context0 *scontext,
                                      const struct se_context0 *tcontext,
                                      se_u16 tclass, struct se_avd *avd,
                                      void *xperms)
{
    struct se_cnode *constraint;
    struct se_role_allow *ra;
    struct se_av_key avkey;
    struct se_av_node *node;
    struct se_class_datum *tclass_datum;
    struct se_ebmap *sattr, *tattr;
    const struct se_eb_node *snode, *tnode;
    unsigned int i, j;

    avd->allowed = 0;
    avd->auditallow = 0;
    avd->auditdeny = 0xffffffffu;
    if (xperms) {
        if (C.xperms_full) {
            se_zero_u32((se_u32 *)xperms, 9u);
        } else {
            se_zero_u32((se_u32 *)((se_u8 *)xperms + 4u), 8u);
            *(volatile se_u16 *)xperms = 0;   /* xperms->len = 0 */
        }
    }
    if (!tclass || tclass > C.ncls) {
        if (C.warn_ratelimited || !p_ratelimit ||
            ((int (*)(void))p_ratelimit)()) {
            pr_info("SELinux: Invalid class %u\n", (unsigned int)tclass);
        }
        return;
    }
    tclass_datum = pd_class_datum(policydb, tclass);
    if (!tclass_datum)
        return;

    avkey.target_class = tclass;
    avkey.specified = SE_AVTAB_AV | SE_AVTAB_XPERMS;
    sattr = pd_attr_map(policydb, scontext->type);
    tattr = pd_attr_map(policydb, tcontext->type);
    if (!sattr || !tattr)
        return;                 /* BUG_ON(!sattr/tattr) 防御 */

    ebitmap_for_each_positive_bit(sattr, snode, i) {
        ebitmap_for_each_positive_bit(tattr, tnode, j) {
            avkey.source_type = (se_u16)(i + 1u);
            avkey.target_type = (se_u16)(j + 1u);
            for (node = (struct se_av_node *)
                     ((void *(*)(void *, void *))p_avtab_node_search)
                         (pd_avtab(policydb), &avkey);
                 node;
                 node = (struct se_av_node *)
                     ((void *(*)(void *, se_u32))p_avtab_node_next)
                         (node, avkey.specified)) {
                if (node->key.specified == SE_AVTAB_ALLOWED)
                    avd->allowed |= node->datum.u.data;
                else if (node->key.specified == SE_AVTAB_AUDITALLOW)
                    avd->auditallow |= node->datum.u.data;
                else if (node->key.specified == SE_AVTAB_AUDITDENY)
                    avd->auditdeny &= node->datum.u.data;
                else if (xperms && (node->key.specified & SE_AVTAB_XPERMS))
                    ((void (*)(void *, void *))p_xperms_drivers)
                        (xperms, node);
            }
            ((void (*)(void *, void *, void *, void *))p_cond_compute_av)
                (pd_cond_avtab(policydb), &avkey, (void *)avd, xperms);
        }
    }

    constraint = (struct se_cnode *)
        se_ldp((const se_u8 *)tclass_datum + C.constraints_off);
    while (constraint) {
        if ((constraint->permissions & avd->allowed) &&
            !se_constraint_expr_eval(policydb, scontext, tcontext, 0,
                                     constraint->expr)) {
            avd->allowed &= ~constraint->permissions;
        }
        constraint = constraint->next;
    }

    if (tclass == C.proc_class &&
        (avd->allowed & C.proc_trans_perms) &&
        scontext->role != tcontext->role) {
        ra = (struct se_role_allow *)
            se_ldp((const se_u8 *)policydb + C.role_allow_off);
        for (; ra; ra = ra->next) {
            if (scontext->role == ra->role &&
                tcontext->role == ra->new_role)
                break;
        }
        if (!ra)
            avd->allowed &= ~C.proc_trans_perms;
    }

    type_attribute_bounds_av(policydb, scontext, tcontext, tclass, avd);
}

static void type_attribute_bounds_av(void *policydb,
                                     const struct se_context0 *scontext,
                                     const struct se_context0 *tcontext,
                                     se_u16 tclass, struct se_avd *avd)
{
    struct se_context0 lo_scontext;
    struct se_context0 lo_tcontext;
    const struct se_context0 *tcontextp = tcontext;
    struct se_avd lo_avd;
    struct se_type_datum *source;
    struct se_type_datum *target;
    se_u32 masked = 0;

    source = pd_type_datum(policydb, scontext->type);
    if (!source)
        return;                 /* BUG_ON(!source) 防御 */
    if (!source->bounds)
        return;
    target = pd_type_datum(policydb, tcontext->type);
    if (!target)
        return;
    memset(&lo_avd, 0, sizeof(lo_avd));
    lo_scontext = *scontext;
    lo_scontext.type = source->bounds;
    if (target->bounds) {
        lo_tcontext = *tcontext;
        lo_tcontext.type = target->bounds;
        tcontextp = &lo_tcontext;
    }
    context_struct_compute_av(policydb, &lo_scontext, tcontextp, tclass,
                              &lo_avd, 0);
    masked = ~lo_avd.allowed & avd->allowed;
    if (!masked)
        return;
    avd->allowed &= ~masked;
    security_dump_masked_av(policydb, scontext, tcontext, tclass, masked,
                            "bounds");
}

/* ---------------- 原生 unmap_class / map_decision（4.19~6.18 逐字） ---------------- */

static inline se_u16 se_unmap_class(const struct se_selinux_map *map,
                                    se_u16 tclass)
{
    if (tclass < map->size)
        return map->mapping[tclass].value;
    return tclass;
}

static void se_map_decision(const struct se_selinux_map *map, se_u16 tclass,
                            struct se_avd *avd, int allow_unknown)
{
    if (tclass < map->size) {
        struct se_selinux_mapping *mapping = &map->mapping[tclass];
        unsigned int i, n = mapping->num_perms;
        se_u32 result;

        for (i = 0, result = 0; i < n; i++) {
            if (avd->allowed & mapping->perms[i])
                result |= (se_u32)1u << i;
            if (allow_unknown && !mapping->perms[i])
                result |= (se_u32)1u << i;
        }
        avd->allowed = result;
        for (i = 0, result = 0; i < n; i++) {
            if (avd->auditallow & mapping->perms[i])
                result |= (se_u32)1u << i;
        }
        avd->auditallow = result;
        for (i = 0, result = 0; i < n; i++) {
            if (avd->auditdeny & mapping->perms[i])
                result |= (se_u32)1u << i;
            if (!allow_unknown && !mapping->perms[i])
                result |= (se_u32)1u << i;
        }
        for (; i < (sizeof(se_u32) * 8u); i++)
            result |= (se_u32)1u << i;
        avd->auditdeny = result;
    }
}

/* ---------------- 原生 security_compute_av（只改策略来源为副本） ---------------- */

int se_compute_av_native(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                         struct se_avd *avd, void *xperms, se_u32 seqno,
                         se_u32 *st_out, se_u32 *tt_out, int *su_out,
                         int *tu_out)
{
    void *policydb = L.copy;
    struct se_context0 *scontext = 0, *tcontext = 0;
    se_u8 sscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u8 tscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u32 st = 0, tt = 0;
    int su = 0, tu = 0;
    se_u16 tclass;
    int allow_unknown;

    if (!C.ok || !policydb || !avd || !g_se_map.mapping)
        return 0;

    /* avd_init(policy, avd) */
    avd->allowed = 0;
    avd->auditallow = 0;
    avd->auditdeny = 0xffffffffu;
    avd->seqno = seqno;
    avd->flags = 0;
    if (xperms)
        *(volatile se_u16 *)xperms = 0;   /* xperms->len = 0 */

    /* if (!selinux_initialized(state)) goto allow; 副本构建即可用 */

    if (se_copy_resolve_sid(policydb, ssid, (void **)&scontext, sscratch,
                            &st, &su))
        goto out;
    if (eb_get_bit((const struct se_ebmap *)
                   ((const se_u8 *)policydb + L.perm), scontext->type))
        avd->flags |= SE_AVD_FLAGS_PERMISSIVE;
    if (C.neveraudit) {
        if (eb_get_bit((const struct se_ebmap *)
                       ((const se_u8 *)policydb + L.perm + 16u),
                       scontext->type))
            avd->flags |= SE_AVD_FLAGS_NEVERAUDIT;
        if (avd->flags == (SE_AVD_FLAGS_PERMISSIVE |
                           SE_AVD_FLAGS_NEVERAUDIT))
            goto allow;
    }

    if (se_copy_resolve_sid(policydb, tsid, (void **)&tcontext, tscratch,
                            &tt, &tu))
        goto out;

    tclass = se_unmap_class(&g_se_map, orig_tclass);
    allow_unknown = pdb_allow_unknown(policydb);
    if (orig_tclass && !tclass) {
        if (allow_unknown)
            goto allow;
        goto out;
    }
    context_struct_compute_av(policydb, scontext, tcontext, tclass, avd,
                              xperms);
    se_map_decision(&g_se_map, orig_tclass, avd, allow_unknown);
out:
    if (st_out)
        *st_out = st;
    if (tt_out)
        *tt_out = tt;
    if (su_out)
        *su_out = su;
    if (tu_out)
        *tu_out = tu;
    if (avd->flags & SE_AVD_FLAGS_NEVERAUDIT) {
        avd->auditallow = 0;
        avd->auditdeny = 0;
    }
    return 1;
allow:
    avd->allowed = 0xffffffffu;
    goto out;
}

int se_compute_av_copy(void *pdb, void *sctx, void *tctx, se_u32 tclass,
                       struct se_avd *avd, void *xperms)
{
    if (!C.ok || !pdb || !avd)
        return 0;
    context_struct_compute_av(pdb, (const struct se_context0 *)sctx,
                              (const struct se_context0 *)tctx,
                              (se_u16)tclass, avd, xperms);
    return 1;
}

/* ---------------- 原生 security_compute_xperms_decision（只改策略来源） ---------------- */
static void security_compute_xperms_decision_inner(void *policydb,
                                                   struct se_xd *xpermd,
                                                   se_u32 ssid, se_u32 tsid,
                                                   se_u16 orig_tclass,
                                                   se_u8 driver, int has_base,
                                                   se_u8 base_perm)
{
    se_u16 tclass;
    struct se_context0 *scontext = 0, *tcontext = 0;
    se_u8 sscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u8 tscratch[SE_CTX_BUF] __attribute__((aligned(8)));
    se_u32 st = 0, tt = 0;
    int su = 0, tu = 0;
    struct se_av_key avkey;
    struct se_av_node *node;
    struct se_ebmap *sattr, *tattr;
    const struct se_eb_node *snode, *tnode;
    unsigned int i, j;
    int allow_unknown;

    if (has_base)
        xpermd->base_perm = base_perm;
    xpermd->driver = driver;
    xpermd->used = 0;
    if (xpermd->allowed)
        se_zero_u32(xpermd->allowed, 8u);
    if (xpermd->auditallow)
        se_zero_u32(xpermd->auditallow, 8u);
    if (xpermd->dontaudit)
        se_zero_u32(xpermd->dontaudit, 8u);

    if (se_copy_resolve_sid(policydb, ssid, (void **)&scontext, sscratch,
                            &st, &su))
        goto out;
    if (se_copy_resolve_sid(policydb, tsid, (void **)&tcontext, tscratch,
                            &tt, &tu))
        goto out;
    tclass = se_unmap_class(&g_se_map, orig_tclass);
    allow_unknown = pdb_allow_unknown(policydb);
    if (orig_tclass && !tclass) {
        if (allow_unknown)
            goto allow;
        goto out;
    }
    if (!tclass || tclass > C.ncls) {
        pr_info("SELinux: Invalid class %hu\n", (unsigned int)tclass);
        goto out;
    }
    avkey.target_class = tclass;
    avkey.specified = SE_AVTAB_XPERMS;
    sattr = pd_attr_map(policydb, scontext->type);
    tattr = pd_attr_map(policydb, tcontext->type);
    if (!sattr || !tattr)
        goto out;
    ebitmap_for_each_positive_bit(sattr, snode, i) {
        ebitmap_for_each_positive_bit(tattr, tnode, j) {
            avkey.source_type = (se_u16)(i + 1u);
            avkey.target_type = (se_u16)(j + 1u);
            for (node = (struct se_av_node *)
                     ((void *(*)(void *, void *))p_avtab_node_search)
                         (pd_avtab(policydb), &avkey);
                 node;
                 node = (struct se_av_node *)
                     ((void *(*)(void *, se_u32))p_avtab_node_next)
                         (node, avkey.specified)) {
                ((void (*)(void *, void *))p_xperms_decision)(xpermd, node);
            }
            ((void (*)(void *, void *, void *))p_cond_compute_xperms)
                (pd_cond_avtab(policydb), &avkey, xpermd);
        }
    }
out:
    return;
allow:
    if (xpermd->allowed)
        se_fill_ff(xpermd->allowed, 8u);
    goto out;
}

int se_compute_xperms_native(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                             se_u8 driver, int has_base, se_u8 base_perm,
                             void *xpermd)
{
    if (!C.ok || !L.copy || !xpermd || !g_se_map.mapping)
        return 0;
    security_compute_xperms_decision_inner(L.copy, (struct se_xd *)xpermd,
                                           ssid, tsid, orig_tclass, driver,
                                           has_base, base_perm);
    return 1;
}

/* ---------------- 布局标定（安装/换代时一次，运行期自证） ---------------- */

static int se_safe_read(se_u64 addr, void *dst, se_u32 n)
{
    if (!se_kptr_ok(addr))
        return -1;
    return se_kread(dst, (void *)(se_ulong)addr, n);
}

static se_u32 se_safe_bit(se_u64 eaddr, se_u32 bit)
{
    se_u8 eb[16], nb[64];
    se_u64 np;
    se_u32 guard = 0;

    if (se_safe_read(eaddr, eb, sizeof(eb)))
        return 0;
    if (se_rd32(eb + SE_EB_HB_OFF) < bit)
        return 0;
    np = se_rd64(eb);
    while (np && guard++ < SE_CHAIN_MAX) {
        se_u32 start;

        if (se_safe_read(np, nb, sizeof(nb)))
            return 0;
        start = se_rd32(nb + SE_EB_START_OFF);
        if (start <= bit) {
            if (start + SE_EB_SIZE > bit) {
                se_u32 d = bit - start;
                se_u32 idx = d >> 6;
                se_u32 ofs = d & 63u;

                if (idx >= SE_EB_UNITS)
                    return 0;
                return (se_u32)((se_rd64(nb + SE_EB_MAPS_OFF + idx * 8u) >> ofs) &
                                1ull);
            }
            np = se_rd64(nb + SE_EB_NEXT_OFF);
        } else {
            break;
        }
    }
    return 0;
}

static int se_flex_hdr_ok(se_u64 arr, se_u32 esz, se_u32 total)
{
    se_u8 h[12];
    se_u32 a, b, c;

    if (se_safe_read(arr, h, sizeof(h)))
        return 0;
    a = se_rd32(h);
    b = se_rd32(h + 4);
    c = se_rd32(h + 8);
    if (!esz || a != esz || b != total || !c)
        return 0;
    if (c < 4096u / esz || c > 65536u / esz)
        return 0;
    return 1;
}

static se_u64 se_flex_get_addr(se_u64 arr, se_u32 idx)
{
    if (!p_flex_get || !se_kptr_ok(arr))
        return 0;
    return (se_u64)(se_ulong)((void *(*)(void *, se_u32))p_flex_get)
        ((void *)(se_ulong)arr, idx);
}

static int se_avtab_shape_ok(const se_u8 *copy, se_u32 off)
{
    se_u64 ht;
    se_u32 nel, nslot, mask;

    if (off < 16u || off + 24u > C.pdb_lim)
        return 0;
    ht = se_rd64(copy + off);
    nel = se_rd32(copy + off + 8u);
    nslot = se_rd32(copy + off + 12u);
    mask = se_rd32(copy + off + 16u);
    if (ht && !se_kptr_ok(ht))
        return 0;
    if (nel > (1u << 22))
        return 0;
    if (nslot < 8u || nslot > (1u << 24) || (nslot & (nslot - 1u)))
        return 0;
    if (mask != nslot - 1u)
        return 0;
    return 1;
}

static int se_cnode_ok(se_u64 p)
{
    se_u8 nb[24], eb[12];
    se_u64 ex, nx;

    if (!se_kptr_ok(p))
        return 0;
    if (se_safe_read(p, nb, sizeof(nb)))
        return 0;
    if (!se_rd32(nb))
        return 0;
    ex = se_rd64(nb + 8u);
    nx = se_rd64(nb + 16u);
    if (!se_kptr_ok(ex))
        return 0;
    if (nx && !se_kptr_ok(nx))
        return 0;
    if (se_safe_read(ex, eb, sizeof(eb)))
        return 0;
    if (se_rd32(eb) < 1u || se_rd32(eb) > 5u)
        return 0;
    return 1;
}

static int se_role_chain_ok(se_u64 head, se_u32 nroles)
{
    se_u8 nb[16];
    se_u32 guard = 0;

    while (head) {
        se_u32 role, nr;

        if (guard++ >= 512u)
            return 0;
        if (se_safe_read(head, nb, sizeof(nb)))
            return 0;
        role = se_rd32(nb);
        nr = se_rd32(nb + 4u);
        if (!role || role > nroles || !nr || nr > nroles)
            return 0;
        head = se_rd64(nb + 8u);
        if (head && !se_kptr_ok(head))
            return 0;
    }
    return 1;
}

static int se_td_val(se_u64 td, se_u32 *val)
{
    se_u8 b[8];

    if (se_safe_read(td, b, sizeof(b)))
        return -1;
    *val = se_rd32(b);
    return 0;
}

static int se_val_type_arr(const se_u8 *copy, se_u32 ntyp, se_u32 off,
                           int *flex_out)
{
    se_u64 arr = se_rd64(copy + off);
    se_u64 p0 = 0, plast = 0;
    se_u32 v0 = 0, vl = 0;

    if (!se_kptr_ok(arr))
        return -1;
    if (!se_safe_read(arr, &p0, 8) && se_kptr_ok(p0) &&
        !se_td_val(p0, &v0) && v0 == 1u) {
        if (!se_safe_read(arr + (se_u64)(ntyp - 1u) * 8u, &plast, 8) &&
            se_kptr_ok(plast) && !se_td_val(plast, &vl) && vl == ntyp) {
            *flex_out = 0;
            return 0;
        }
    }
    if (p_flex_get && se_flex_hdr_ok(arr, 8u, ntyp)) {
        se_u64 slot0, slotl, td0, tdl;

        slot0 = se_flex_get_addr(arr, 0);
        slotl = se_flex_get_addr(arr, ntyp - 1u);
        if (slot0 && slotl &&
            !se_safe_read(slot0, &td0, 8) && se_kptr_ok(td0) &&
            !se_safe_read(slotl, &tdl, 8) && se_kptr_ok(tdl) &&
            !se_td_val(td0, &v0) && v0 == 1u &&
            !se_td_val(tdl, &vl) && vl == ntyp) {
            *flex_out = 1;
            return 0;
        }
    }
    return -1;
}

static int se_attr_elem_ok(se_u64 eaddr, se_u32 type, se_u32 ntyp)
{
    se_u8 eb[16];
    se_u32 hb, limit;
    se_u64 np;

    if (!se_kptr_ok(eaddr))
        return 0;
    if (se_safe_read(eaddr, eb, sizeof(eb)))
        return 0;
    hb = se_rd32(eb + SE_EB_HB_OFF);
    np = se_rd64(eb);
    limit = ((ntyp + SE_EB_SIZE - 1u) / SE_EB_SIZE) * SE_EB_SIZE;
    if (hb == 0 || hb > limit)
        return 0;
    if (!se_kptr_ok(np))
        return 0;
    return se_safe_bit(eaddr, type - 1u) != 0;
}

static int se_try_attr_map(const se_u8 *copy, se_u32 off, se_u32 ntyp,
                           int *flex_out)
{
    se_u64 p = se_rd64(copy + off);
    se_u32 idxs[3];
    se_u32 i;

    if (!se_kptr_ok(p))
        return 0;
    idxs[0] = 1u;
    idxs[1] = (ntyp + 1u) / 2u;
    if (!idxs[1])
        idxs[1] = 1u;
    idxs[2] = ntyp;

    if (p_flex_get && se_flex_hdr_ok(p, 16u, ntyp)) {
        for (i = 0; i < 3u; i++) {
            se_u64 ep = se_flex_get_addr(p, idxs[i] - 1u);

            if (!se_attr_elem_ok(ep, idxs[i], ntyp))
                return 0;
        }
        *flex_out = 1;
        return 1;
    }
    for (i = 0; i < 3u; i++) {
        se_u64 ep = p + (se_u64)(idxs[i] - 1u) * 16u;

        if (!se_attr_elem_ok(ep, idxs[i], ntyp))
            return 0;
    }
    *flex_out = 0;
    return 1;
}

static int se_derive_attr_map(const se_u8 *copy)
{
    se_u32 off, found_off = 0, found_cnt = 0;
    int found_flex = 0;

    for (off = 0; off + 8u <= C.pdb_lim; off += 8u) {
        int flex = 0;

        if (!se_try_attr_map(copy, off, C.ntyp, &flex))
            continue;
        found_cnt++;
        if (found_cnt == 1u) {
            found_off = off;
            found_flex = flex;
        }
    }
    if (found_cnt != 1u) {
        pr_info("sehide: compute attr_map candidates=%u\n", found_cnt);
        return -1;
    }
    C.attr_map_off = found_off;
    C.attr_flex = found_flex;
    return 0;
}

static int se_derive_cond_avtab(const se_u8 *copy)
{
    se_u32 imm = 0, off;
    int cnt = 0, pick = 0;

    if (p_compute_av && p_cond_compute_av &&
        !se_find_caller_imm((se_ulong)p_compute_av, (se_ulong)p_cond_compute_av,
                            16384u, &imm)) {
        if (imm != L.avtab_off && se_avtab_shape_ok(copy, imm)) {
            C.cond_avtab_off = imm;
            return 0;
        }
    }
    for (off = L.avtab_off + 24u; off + 24u <= C.pdb_lim; off += 8u) {
        if (!se_avtab_shape_ok(copy, off))
            continue;
        cnt++;
        if (cnt == 1)
            pick = off;
    }
    if (cnt != 1) {
        pr_info("sehide: compute cond_avtab scan cnt=%d imm=%u\n", cnt, imm);
        return -1;
    }
    C.cond_avtab_off = pick;
    return 0;
}

static int se_derive_role_allow(const se_u8 *copy, se_u32 cond_off)
{
    se_u32 prim = (kver >= SE_KVER_57) ? cond_off + 40u : cond_off + 32u;
    se_u32 sec = (kver >= SE_KVER_57) ? cond_off + 32u : cond_off + 40u;
    se_u64 q1, q2;
    int v1, v2;

    if (prim + 8u > C.pdb_lim || sec + 8u > C.pdb_lim)
        return -1;
    q1 = se_rd64(copy + prim);
    q2 = se_rd64(copy + sec);
    v1 = se_role_chain_ok(q1, C.nroles);
    v2 = se_role_chain_ok(q2, C.nroles);
    if (q1 && v1) {
        C.role_allow_off = prim;
        return 0;
    }
    if (q2 && v2) {
        C.role_allow_off = sec;
        return 0;
    }
    if (!q1 && !q2 && v1 && v2) {
        C.role_allow_off = prim;
        return 0;
    }
    pr_info("sehide: compute role_allow invalid prim=%016llx sec=%016llx\n",
            (unsigned long long)q1, (unsigned long long)q2);
    return -1;
}

static int se_derive_constraints(const se_u8 *copy)
{
    se_u32 coff = SE_CD_CONSTRAINTS_BASE + L.symtab_stride;
    se_u64 arr;
    se_u32 c;

    if (coff < 32u || coff > 128u)
        return -1;
    arr = se_rd64(copy + C.class_arr_off);
    if (!se_kptr_ok(arr))
        return -1;
    for (c = 1u; c <= C.ncls; c++) {
        se_u64 cd, cn;

        if (se_safe_read(arr + (se_u64)(c - 1u) * 8u, &cd, 8))
            return -1;
        if (!se_kptr_ok(cd))
            return -1;
        if (se_safe_read(cd + coff, &cn, 8))
            return -1;
        if (cn && !se_cnode_ok(cn))
            return -1;
    }
    C.constraints_off = coff;
    return 0;
}

struct se_type_set {
    struct se_ebmap types;
};

/*
 * 对齐 KernelSU add_typeattribute_raw：把 type 加入属性 attr 的成员关系，
 * 同时展开约束表达式 e->names，使 CEXPR_NAMES 约束按属性成员生效。
 * 仅用于副本策略构造期；失败返回 -1，不半改。
 */
int se_copy_add_attr(void *pdb, se_u32 type, const char *attr_name)
{
    const se_u8 *copy = (const se_u8 *)pdb;
    se_u32 atv = 0, ncls, ntyp, lim, off;
    se_u32 names_off, class_arr_off, coff;
    se_u32 found_off = 0, found_cnt = 0;
    int found_flex = 0, flex = 0;
    struct se_ebmap *m = 0;
    void *class_arr;
    se_u32 c;

    if (!pdb || !type || !attr_name || !p_ebitmap_set)
        return -1;
    if (se_type_val_at(pdb, attr_name, &atv) || !atv)
        return -1;
    ncls = se_sym_nprim(copy, 1u);
    ntyp = se_sym_nprim(copy, 3u);
    if (!L.symtab_off || !L.symtab_stride || !L.sym_num ||
        !ncls || !ntyp || type > ntyp || atv > ntyp)
        return -1;
    {
        void *sym = (void *)(copy + L.symtab_off +
                             3u * L.symtab_stride);
        void *d = se_sym_search(sym, attr_name);
        se_u8 db[12];

        if (!d || !se_kptr_ok((se_u64)(se_ulong)d) ||
            se_safe_read((se_u64)(se_ulong)d, db, 10u) ||
            db[9] != 1u)
            return -1;
    }
    lim = SE_POL_BUF - L.pdb_off;
    if (lim > SE_PDB_BUF)
        lim = SE_PDB_BUF;
    for (off = 0; off + 8u <= lim; off += 8u) {
        if (!se_try_attr_map(copy, off, ntyp, &flex))
            continue;
        found_cnt++;
        if (found_cnt == 1u) {
            found_off = off;
            found_flex = flex;
        }
    }
    if (found_cnt != 1u)
        return -1;

    if (!found_flex) {
        struct se_ebmap *arr =
            (struct se_ebmap *)se_ldp(copy + found_off);

        if (!arr || !se_kptr_ok((se_u64)(se_ulong)arr))
            return -1;
        m = &arr[type - 1u];
    } else {
        void *arr = se_ldp(copy + found_off);

        if (!arr || !p_flex_get)
            return -1;
        m = (struct se_ebmap *)
            ((void *(*)(void *, se_u32))p_flex_get)(arr, type - 1u);
        if (!m || !se_kptr_ok((se_u64)(se_ulong)m))
            return -1;
    }

    names_off = L.symtab_off + L.sym_num * L.symtab_stride;
    class_arr_off = names_off + 64u;
    coff = SE_CD_CONSTRAINTS_BASE + L.symtab_stride;
    if (coff < 32u || coff > 128u || class_arr_off + 8u > lim)
        return -1;
    class_arr = se_ldp(copy + class_arr_off);
    if (!class_arr || !se_kptr_ok((se_u64)(se_ulong)class_arr))
        return -1;

    /* 先校验全部 class 的 constraints 链，避免布局漂移时半改。 */
    for (c = 1u; c <= ncls; c++) {
        void *cd = se_ldp((const se_u8 *)class_arr +
                          (se_u64)(c - 1u) * 8u);
        struct se_cnode *cn;

        if (!cd || !se_kptr_ok((se_u64)(se_ulong)cd))
            return -1;
        cn = (struct se_cnode *)se_ldp((const se_u8 *)cd + coff);
        if (cn && !se_cnode_ok((se_u64)(se_ulong)cn))
            return -1;
    }

    if (((int (*)(void *, se_ulong, int))p_ebitmap_set)
            (m, (se_ulong)(atv - 1u), 1))
        return -1;
    if (se_eb_bit_raw(m, atv - 1u) != 1)
        return -1;

    for (c = 1u; c <= ncls; c++) {
        void *cd = se_ldp((const se_u8 *)class_arr +
                          (se_u64)(c - 1u) * 8u);
        struct se_cnode *cn =
            (struct se_cnode *)se_ldp((const se_u8 *)cd + coff);
        se_u32 guard = 0;

        for (; cn; cn = cn->next) {
            struct se_cexpr *e;

            if (++guard > SE_CHAIN_MAX || !se_kptr_ok((se_u64)(se_ulong)cn))
                return -1;
            for (e = cn->expr; e; e = e->next) {
                struct se_type_set *ts;

                if (e->expr_type != SE_CEXPR_NAMES)
                    continue;
                ts = (struct se_type_set *)e->type_names;
                if (!ts || !se_kptr_ok((se_u64)(se_ulong)ts))
                    continue;
                if (se_eb_bit_raw(&ts->types, atv - 1u)) {
                    if (((int (*)(void *, se_ulong, int))p_ebitmap_set)
                            (&e->names, (se_ulong)(type - 1u), 1))
                        return -1;
                }
            }
        }
    }
    return 0;
}

void se_compute_note_swap(void *pdb)
{
    if (!C.ok || !pdb)
        return;
    if (se_sym_nprim((const se_u8 *)pdb, 1u) == C.ncls &&
        se_sym_nprim((const se_u8 *)pdb, 2u) == C.nroles &&
        se_sym_nprim((const se_u8 *)pdb, 3u) == C.ntyp)
        return;
    C.ok = 0;
    se_compute_derive();
}

int se_compute_derive(void)
{
    void *copy = L.copy;
    se_u32 names_off;
    se_u32 ncls, ntyp, nroles;
    se_u64 p;

    if (!L.ok || !copy || !L.symtab_off || !L.symtab_stride || !L.avtab_off)
        return -1;
    if (C.ok &&
        se_sym_nprim((const se_u8 *)copy, 1u) == C.ncls &&
        se_sym_nprim((const se_u8 *)copy, 2u) == C.nroles &&
        se_sym_nprim((const se_u8 *)copy, 3u) == C.ntyp)
        return 0;

    if (!p_avtab_node_search || !p_avtab_node_next || !p_cond_compute_av ||
        !p_cond_compute_xperms || !p_xperms_drivers || !p_xperms_decision ||
        !p_get_bit || !p_eb_equal || !p_eb_contains) {
        pr_info("sehide: compute symbols missing s=%d n=%d ca=%d cx=%d xd=%d xpd=%d eb=%d ec=%d gb=%d\n",
                p_avtab_node_search ? 1 : 0, p_avtab_node_next ? 1 : 0,
                p_cond_compute_av ? 1 : 0, p_cond_compute_xperms ? 1 : 0,
                p_xperms_drivers ? 1 : 0, p_xperms_decision ? 1 : 0,
                p_eb_equal ? 1 : 0, p_eb_contains ? 1 : 0,
                p_get_bit ? 1 : 0);
        return -1;
    }
    if (L.sym_num != 8u || L.pdb_off >= SE_POL_BUF)
        return -1;

    memset(&C, 0, sizeof(C));
    C.pdb_lim = SE_POL_BUF - L.pdb_off;
    if (C.pdb_lim > SE_PDB_BUF)
        C.pdb_lim = SE_PDB_BUF;

    ncls = se_sym_nprim((const se_u8 *)copy, 1u);
    nroles = se_sym_nprim((const se_u8 *)copy, 2u);
    ntyp = se_sym_nprim((const se_u8 *)copy, 3u);
    if (!ncls || ncls > 65535u || !nroles || nroles > 65535u ||
        !ntyp || ntyp > 65535u)
        return -1;
    C.ncls = ncls;
    C.nroles = nroles;
    C.ntyp = ntyp;
    C.symtab_ptr = (L.symtab_stride == 16u);
    C.xperms_full = (kver >= SE_KVER_613);
    C.neveraudit = (kver >= SE_KVER_617);
    C.warn_ratelimited = (kver >= VERSION(6, 10, 0));

    names_off = L.symtab_off + L.sym_num * L.symtab_stride;
    C.names_off = names_off;
    C.class_arr_off = names_off + 64u;
    C.role_arr_off = names_off + 72u;
    C.type_arr_off = names_off + 88u;
    if (C.type_arr_off + 8u > C.pdb_lim || !L.lenoff || !L.perm ||
        L.lenoff + 16u > C.pdb_lim)
        return -1;
    /* len 后紧跟 policyvers，校验 allow_unknown 位域偏移 */
    if (se_rd32((const se_u8 *)copy + L.lenoff + 8u) != L.vers) {
        pr_info("sehide: compute policyvers offset mismatch\n");
        return -1;
    }
    if (se_val_type_arr((const se_u8 *)copy, ntyp, C.type_arr_off,
                        &C.type_flex))
        return -1;

    {
        se_u8 b[8];
        se_u64 arr, last = 0;

        arr = se_rd64((const se_u8 *)copy + C.class_arr_off);
        if (!se_kptr_ok(arr) || se_safe_read(arr, &p, 8) || !se_kptr_ok(p) ||
            se_safe_read(p, b, sizeof(b)) || (se_rd32(b) & 0xffffu) != 1u)
            return -1;
        if (se_safe_read(arr + (se_u64)(ncls - 1u) * 8u, &last, 8) ||
            !se_kptr_ok(last) || se_safe_read(last, b, sizeof(b)) ||
            (se_rd32(b) & 0xffffu) != ncls)
            return -1;
        arr = se_rd64((const se_u8 *)copy + C.role_arr_off);
        if (!se_kptr_ok(arr) || se_safe_read(arr, &p, 8) || !se_kptr_ok(p) ||
            se_safe_read(p, b, sizeof(b)) || se_rd32(b) != 1u)
            return -1;
        if (se_safe_read(arr + (se_u64)(nroles - 1u) * 8u, &last, 8) ||
            !se_kptr_ok(last) || se_safe_read(last, b, sizeof(b)) ||
            se_rd32(b) != nroles)
            return -1;
    }

    if (se_derive_cond_avtab((const se_u8 *)copy) ||
        se_derive_role_allow((const se_u8 *)copy, C.cond_avtab_off) ||
        se_derive_attr_map((const se_u8 *)copy) ||
        se_derive_constraints((const se_u8 *)copy)) {
        pr_info("sehide: compute layout derive failed\n");
        return -1;
    }

    {
        se_u32 pc = 0, mask = 0;

        if (se_class_val_at(copy, "process", &pc) || !(pc & 0xffffu))
            return -1;
        pc &= 0xffffu;
        if (se_class_perm_mask_at(copy, "process", "transition",
                                  "dyntransition", &mask) || !mask)
            return -1;
        C.proc_class = pc;
        C.proc_trans_perms = mask;
    }

    C.ok = 1;
    pr_info("sehide: compute ready(native) cond=%u role_allow=%u attr=%u(flex=%d) "
            "cls_arr=%u type_arr=%u(flex=%d) cons=%u names=%u proc=%u/%08x\n",
            C.cond_avtab_off, C.role_allow_off, C.attr_map_off, C.attr_flex,
            C.class_arr_off, C.type_arr_off, C.type_flex, C.constraints_off,
            C.names_off, C.proc_class, C.proc_trans_perms);
    return 0;
}
