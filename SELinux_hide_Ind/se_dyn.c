/*
 * se_dyn.c — 副本新增 ALLOW 规则表。
 *
 * baseline = live 策略已判过的 ALLOW 集；/load blob 与 KSU sepolicy 改动
 * 只把相对 baseline 新增/变化的权限位合并进动态表，avc_denied 命中后
 * 由决策层在副本上做约束确认。
 */

#include "sehide.h"

#define SE_DYN_WORDS      8u          /* policy class 0..255 */
#define SE_DYN_MAX_RULES  262144u
#define SE_DYN_WALK_MAX   400000u

struct se_dyn_rule {
    se_u16 src;
    se_u16 tgt;
    se_u16 cls;     /* policy 类值 */
    se_u16 pad;
    se_u32 mask;    /* policy 权限位 */
};

struct se_dyn_bdir {
    se_u32 key;     /* (tgt << 16) | cls */
    se_u32 start;
    se_u32 n;
};

struct se_dyn_snap {
    struct se_dyn_rule *rules;   /* 按 (tgt, cls, src) 排序 */
    se_u32 nrules;
    struct se_dyn_bdir *bdir;    /* 按 key 排序的桶目录 */
    se_u32 nbuckets;
    se_u32 cls_mask[SE_DYN_WORDS];
};

static struct se_dyn_rule *g_base;
static se_u32 g_base_n;
static se_u32 g_base_cap;
static int g_base_ok;

static struct se_dyn_rule *g_tab;
static struct se_dyn_rule *g_tab_retired;
static se_u32 g_tab_n;
static se_u32 g_tab_cap;
static struct se_dyn_snap *g_snap;
static struct se_dyn_snap *g_snap_retired;
static int g_dyn_dirty;
static int g_rec_on;

static se_u64 se_dyn_key(se_u32 src, se_u32 tgt, se_u32 cls)
{
    return ((se_u64)src << 32) | ((se_u64)tgt << 16) | (se_u64)cls;
}

static int se_dyn_rule_cmp(const struct se_dyn_rule *a,
                           const struct se_dyn_rule *b)
{
    se_u64 ka = se_dyn_key(a->src, a->tgt, a->cls);
    se_u64 kb = se_dyn_key(b->src, b->tgt, b->cls);

    return ka < kb ? -1 : (ka > kb ? 1 : 0);
}

static void se_dyn_sift(struct se_dyn_rule *a, se_u32 start, se_u32 end)
{
    se_u32 root = start;

    for (;;) {
        se_u32 child = root * 2u + 1u;
        struct se_dyn_rule t;

        if (child >= end)
            return;
        if (child + 1u < end &&
            se_dyn_rule_cmp(&a[child], &a[child + 1u]) < 0)
            child++;
        if (se_dyn_rule_cmp(&a[root], &a[child]) >= 0)
            return;
        t = a[root];
        a[root] = a[child];
        a[child] = t;
        root = child;
    }
}

static void se_dyn_sort(struct se_dyn_rule *a, se_u32 n)
{
    se_u32 i;

    if (!n)
        return;
    for (i = n / 2u; i-- > 0u;)
        se_dyn_sift(a, i, n);
    for (i = n - 1u; i > 0u; i--) {
        struct se_dyn_rule t = a[0];

        a[0] = a[i];
        a[i] = t;
        se_dyn_sift(a, 0, i);
    }
}

static int se_dyn_snap_cmp(const struct se_dyn_rule *a,
                           const struct se_dyn_rule *b)
{
    se_u64 ka = ((se_u64)a->tgt << 32) | ((se_u64)a->cls << 16) |
                (se_u64)a->src;
    se_u64 kb = ((se_u64)b->tgt << 32) | ((se_u64)b->cls << 16) |
                (se_u64)b->src;

    return ka < kb ? -1 : (ka > kb ? 1 : 0);
}

static void se_dyn_sift_snap(struct se_dyn_rule *a, se_u32 start, se_u32 end)
{
    se_u32 root = start;

    for (;;) {
        se_u32 child = root * 2u + 1u;
        struct se_dyn_rule t;

        if (child >= end)
            return;
        if (child + 1u < end &&
            se_dyn_snap_cmp(&a[child], &a[child + 1u]) < 0)
            child++;
        if (se_dyn_snap_cmp(&a[root], &a[child]) >= 0)
            return;
        t = a[root];
        a[root] = a[child];
        a[child] = t;
        root = child;
    }
}

static void se_dyn_sort_snap(struct se_dyn_rule *a, se_u32 n)
{
    se_u32 i;

    if (!n)
        return;
    for (i = n / 2u; i-- > 0u;)
        se_dyn_sift_snap(a, i, n);
    for (i = n - 1u; i > 0u; i--) {
        struct se_dyn_rule t = a[0];

        a[0] = a[i];
        a[i] = t;
        se_dyn_sift_snap(a, 0, i);
    }
}

static se_u32 se_dyn_base_mask(se_u32 src, se_u32 tgt, se_u32 cls)
{
    se_u64 key;
    se_u32 lo, hi;

    if (!g_base_ok || !g_base_n)
        return 0;
    key = se_dyn_key(src, tgt, cls);
    lo = 0;
    hi = g_base_n;
    while (lo < hi) {
        se_u32 mid = lo + ((hi - lo) >> 1u);
        se_u64 k = se_dyn_key(g_base[mid].src, g_base[mid].tgt,
                              g_base[mid].cls);

        if (k == key)
            return g_base[mid].mask;
        if (k < key)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return 0;
}

typedef int (*se_dyn_av_cb)(se_u32 src, se_u32 tgt, se_u32 cls,
                            se_u32 mask, void *ctx);

static int se_dyn_chain(se_u64 node, se_dyn_av_cb cb, void *ctx,
                        se_u32 *total)
{
    while (node) {
        se_u8 hdr[16];
        se_u64 next = 0;
        se_u16 src, tgt, cls, spec;
        se_u32 data;

        if (!se_kptr_ok(node) || ++(*total) > SE_DYN_WALK_MAX)
            return -1;
        if (se_kread(hdr, (void *)(se_ulong)node, sizeof(hdr)) ||
            se_kread(&next, (void *)(se_ulong)(node + 16u), 8u))
            return -1;
        src = (se_u16)(hdr[0] | ((se_u16)hdr[1] << 8u));
        tgt = (se_u16)(hdr[2] | ((se_u16)hdr[3] << 8u));
        cls = (se_u16)(hdr[4] | ((se_u16)hdr[5] << 8u));
        spec = (se_u16)(hdr[6] | ((se_u16)hdr[7] << 8u));
        data = se_rd32(hdr + 8u);
        if ((spec & 1u) && data &&
            cb((se_u32)src, (se_u32)tgt, (se_u32)cls, data, ctx))
            return -1;
        node = next;
    }
    return 0;
}

static int se_dyn_walk_avtab(void *pdb, se_dyn_av_cb cb, void *ctx)
{
    se_u8 *avtab = (se_u8 *)pdb + L.avtab_off;
    se_u64 htable;
    se_u32 nslot, total = 0, h;

    if (!pdb || !L.avtab_off || !L.ok)
        return -1;
    if (se_kread(&htable, avtab, 8u) ||
        se_kread(&nslot, avtab + 12u, 4u))
        return -1;
    if (!htable || !nslot || !se_kptr_ok(htable))
        return -1;

    if (kver < SE_KVER_51) {
        /* 4.19-5.0: struct flex_array；parts[] 在偏移 24，元素指针 8B。 */
        se_u8 meta[32];
        se_u32 epp, cur_part = ~0u;
        se_u64 part = 0;

        if (se_kread(meta, (void *)(se_ulong)htable, sizeof(meta)))
            return -1;
        epp = se_rd32(meta + 8u);
        if (!epp || epp > 65536u)
            return -1;
        for (h = 0; h < nslot; h++) {
            se_u32 part_idx = h / epp;
            se_u32 in_part = h % epp;
            se_u64 head = 0;

            if (part_idx != cur_part) {
                if (se_kread(&part, (void *)(se_ulong)(htable + 24u +
                             (se_u64)part_idx * 8u), 8u) ||
                    !part || !se_kptr_ok(part))
                    return -1;
                cur_part = part_idx;
            }
            if (se_kread(&head, (void *)(se_ulong)(part +
                         (se_u64)in_part * 8u), 8u))
                return -1;
            if (head && se_dyn_chain(head, cb, ctx, &total))
                return -1;
        }
        return 0;
    }
    for (h = 0; h < nslot; h++) {
        se_u64 head = 0;

        if (se_kread(&head, (void *)(se_ulong)(htable + (se_u64)h * 8u), 8u))
            return -1;
        if (head && se_dyn_chain(head, cb, ctx, &total))
            return -1;
    }
    return 0;
}

static int se_dyn_collect(se_u32 src, se_u32 tgt, se_u32 cls, se_u32 mask,
                          void *ctx)
{
    if (g_base_n >= SE_DYN_MAX_RULES)
        return -1;
    if (g_base_n >= g_base_cap) {
        se_u32 ncap = g_base_cap ? g_base_cap * 2u : 1024u;
        struct se_dyn_rule *nv;

        if (ncap > SE_DYN_MAX_RULES)
            ncap = SE_DYN_MAX_RULES;
        nv = se_alloc((se_ulong)ncap * sizeof(*nv));
        if (!nv)
            return -1;
        if (g_base && g_base_n)
            memcpy(nv, g_base, (se_ulong)g_base_n * sizeof(*nv));
        if (g_base)
            se_free(g_base);
        g_base = nv;
        g_base_cap = ncap;
    }
    g_base[g_base_n].src = (se_u16)src;
    g_base[g_base_n].tgt = (se_u16)tgt;
    g_base[g_base_n].cls = (se_u16)cls;
    g_base[g_base_n].pad = 0;
    g_base[g_base_n].mask = mask;
    g_base_n++;
    (void)ctx;
    return 0;
}

static void se_dyn_snap_free(struct se_dyn_snap *s)
{
    if (!s)
        return;
    if (s->rules)
        se_free(s->rules);
    if (s->bdir)
        se_free(s->bdir);
    se_free(s);
}

static void se_dyn_clear_all(void)
{
    if (g_base)
        se_free(g_base);
    if (g_tab_retired)
        se_free(g_tab_retired);
    if (g_tab)
        se_free(g_tab);
    if (g_snap_retired)
        se_dyn_snap_free(g_snap_retired);
    if (g_snap)
        se_dyn_snap_free(g_snap);
    g_base = 0;
    g_base_n = 0;
    g_base_cap = 0;
    g_base_ok = 0;
    g_tab = 0;
    g_tab_retired = 0;
    g_tab_n = 0;
    g_tab_cap = 0;
    g_snap = 0;
    g_snap_retired = 0;
    g_dyn_dirty = 0;
}

void se_dyn_reset(void)
{
    se_dyn_clear_all();
    g_rec_on = 0;
}

int se_dyn_capture_base(void *pdb)
{
    se_dyn_clear_all();
    if (se_dyn_walk_avtab(pdb, se_dyn_collect, 0)) {
        se_dyn_clear_all();
        return -1;
    }
    se_dyn_sort(g_base, g_base_n);
    g_base_ok = 1;
    return 0;
}

static int se_dyn_tab_grow(void)
{
    se_u32 ncap = g_tab_cap ? g_tab_cap * 2u : 64u;
    struct se_dyn_rule *nv;

    if (g_tab_n >= SE_DYN_MAX_RULES)
        return -1;
    if (ncap > SE_DYN_MAX_RULES)
        ncap = SE_DYN_MAX_RULES;
    nv = se_alloc((se_ulong)ncap * sizeof(*nv));
    if (!nv)
        return -1;
    if (g_tab && g_tab_n)
        memcpy(nv, g_tab, (se_ulong)g_tab_n * sizeof(*nv));
    if (g_tab_retired)
        se_free(g_tab_retired);
    g_tab_retired = g_tab;
    g_tab = nv;
    g_tab_cap = ncap;
    return 0;
}

static struct se_dyn_rule *se_dyn_tab_find(se_u32 src, se_u32 tgt,
                                           se_u32 cls)
{
    se_u32 i;

    for (i = 0; i < g_tab_n; i++) {
        if (g_tab[i].src == (se_u16)src &&
            g_tab[i].tgt == (se_u16)tgt &&
            g_tab[i].cls == (se_u16)cls)
            return &g_tab[i];
    }
    return 0;
}

static int se_dyn_add_delta(se_u32 src, se_u32 tgt, se_u32 cls, se_u32 bits)
{
    struct se_dyn_rule *r;
    se_u32 delta;

    if (!g_base_ok || !bits || !src || !tgt || !cls ||
        src > 65535u || tgt > 65535u || cls > 65535u)
        return 0;
    delta = bits & ~se_dyn_base_mask(src, tgt, cls);
    if (!delta)
        return 0;
    r = se_dyn_tab_find(src, tgt, cls);
    if (r) {
        if (delta & ~r->mask) {
            r->mask |= delta;
            g_dyn_dirty = 1;
        }
        return 0;
    }
    if (g_tab_n >= g_tab_cap && se_dyn_tab_grow())
        return -1;
    r = &g_tab[g_tab_n++];
    r->src = (se_u16)src;
    r->tgt = (se_u16)tgt;
    r->cls = (se_u16)cls;
    r->pad = 0;
    r->mask = delta;
    g_dyn_dirty = 1;
    return 0;
}

static int se_dyn_delta_cb(se_u32 src, se_u32 tgt, se_u32 cls, se_u32 mask,
                           void *ctx)
{
    (void)ctx;
    return se_dyn_add_delta(src, tgt, cls, mask) ? -1 : 0;
}

static struct se_dyn_snap *se_dyn_snap_load(void)
{
    struct se_dyn_snap *s = g_snap;

    __asm__ __volatile__("dmb ishld" ::: "memory");
    return s;
}

static void se_dyn_snap_publish(struct se_dyn_snap *ns)
{
    if (g_snap_retired) {
        se_dyn_snap_free(g_snap_retired);
        g_snap_retired = 0;
    }
    g_snap_retired = g_snap;
    __asm__ __volatile__("dmb ishst" ::: "memory");
    g_snap = ns;
    g_dyn_dirty = 0;
}

static int se_dyn_rebuild(void)
{
    struct se_dyn_snap *ns;
    struct se_dyn_rule *rules;
    struct se_dyn_bdir *bdir;
    se_u32 i, n = 0, w, nb = 0, bi = 0;

    if (!g_tab_n) {
        se_dyn_snap_publish(0);
        return 0;
    }
    ns = se_alloc(sizeof(*ns));
    if (!ns)
        return -1;
    memset(ns, 0, sizeof(*ns));
    rules = se_alloc((se_ulong)g_tab_n * sizeof(*rules));
    if (!rules) {
        se_free(ns);
        return -1;
    }
    for (i = 0; i < g_tab_n; i++) {
        if (g_tab[i].mask)
            rules[n++] = g_tab[i];
    }
    if (!n) {
        se_free(rules);
        se_free(ns);
        se_dyn_snap_publish(0);
        return 0;
    }
    se_dyn_sort_snap(rules, n);
    /* 同 key 合并，顺便压缩空/重复条目 */
    w = 0;
    for (i = 0; i < n; i++) {
        if (w && rules[w - 1u].src == rules[i].src &&
            rules[w - 1u].tgt == rules[i].tgt &&
            rules[w - 1u].cls == rules[i].cls) {
            rules[w - 1u].mask |= rules[i].mask;
        } else {
            if (w != i)
                rules[w] = rules[i];
            w++;
        }
    }
    n = w;
    for (i = 0; i < n;) {
        se_u16 tgt = rules[i].tgt, cls = rules[i].cls;
        se_u32 j = i + 1u;

        while (j < n && rules[j].tgt == tgt && rules[j].cls == cls)
            j++;
        nb++;
        i = j;
    }
    bdir = se_alloc((se_ulong)nb * sizeof(*bdir));
    if (!bdir) {
        se_free(rules);
        se_free(ns);
        return -1;
    }
    memset(bdir, 0, (se_ulong)nb * sizeof(*bdir));
    for (i = 0; i < n;) {
        se_u16 tgt = rules[i].tgt, cls = rules[i].cls;
        se_u32 j = i + 1u;

        while (j < n && rules[j].tgt == tgt && rules[j].cls == cls)
            j++;
        bdir[bi].key = ((se_u32)tgt << 16) | (se_u32)cls;
        bdir[bi].start = i;
        bdir[bi].n = j - i;
        bi++;
        if (cls < SE_DYN_WORDS * 32u)
            ns->cls_mask[cls >> 5u] |= 1u << (cls & 31u);
        i = j;
    }
    ns->rules = rules;
    ns->nrules = n;
    ns->bdir = bdir;
    ns->nbuckets = nb;
    se_dyn_snap_publish(ns);
    return 0;
}

int se_dyn_merge_blob(void *pdb)
{
    int rc;

    if (!g_base_ok)
        return -1;
    rc = se_dyn_walk_avtab(pdb, se_dyn_delta_cb, 0);
    if (!rc && g_dyn_dirty && se_dyn_rebuild())
        pr_info("sehide: dyn snapshot build failed\n");
    return rc;
}

int se_dyn_active(void)
{
    struct se_dyn_snap *s = se_dyn_snap_load();

    return s && s->nrules && L.copy;
}

void se_dyn_begin_record(void)
{
    g_rec_on = 1;
}

void se_dyn_end_record(void)
{
    g_rec_on = 0;
    if (g_dyn_dirty && se_dyn_rebuild())
        pr_info("sehide: dyn snapshot build failed\n");
}

void se_dyn_note_change(void *pdb, se_u32 src, se_u32 tgt, se_u32 cls,
                        se_u32 bits, int deny)
{
    struct se_dyn_rule *r;

    if (!g_rec_on || !bits || !L.ok || pdb != L.copy || !g_base_ok)
        return;
    if (!src || !tgt || !cls || src > 65535u || tgt > 65535u ||
        cls > 65535u)
        return;
    if (!deny) {
        se_dyn_add_delta(src, tgt, cls, bits);
        return;
    }
    r = se_dyn_tab_find(src, tgt, cls);
    if (r && (r->mask & bits)) {
        r->mask &= ~bits;
        g_dyn_dirty = 1;
    }
}

int se_dyn_class_wanted(se_u32 pol_cls)
{
    struct se_dyn_snap *s = se_dyn_snap_load();

    if (!s || !s->nrules || !L.copy || !pol_cls ||
        pol_cls >= SE_DYN_WORDS * 32u)
        return 0;
    return (s->cls_mask[pol_cls >> 5u] >> (pol_cls & 31u)) & 1u;
}

int se_dyn_match(se_u32 src, se_u32 tgt, se_u32 pol_cls, se_u32 polreq)
{
    struct se_dyn_snap *s = se_dyn_snap_load();
    struct se_dyn_bdir *bd;
    se_u32 key, lo, hi, mid;

    if (!s || !s->nrules || !s->rules || !s->bdir || !L.copy ||
        !polreq || !src || !tgt || !pol_cls ||
        src > 65535u || tgt > 65535u || pol_cls > 65535u)
        return 0;
    key = ((se_u32)(se_u16)tgt << 16) | (se_u16)pol_cls;
    lo = 0;
    hi = s->nbuckets;
    while (lo < hi) {
        mid = lo + ((hi - lo) >> 1u);
        if (s->bdir[mid].key == key) {
            bd = &s->bdir[mid];
            goto found;
        }
        if (s->bdir[mid].key < key)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return 0;
found:
    lo = bd->start;
    hi = lo + bd->n;
    while (lo < hi) {
        mid = lo + ((hi - lo) >> 1u);
        if (s->rules[mid].src == (se_u16)src)
            return (polreq & ~s->rules[mid].mask) == 0;
        if (s->rules[mid].src < (se_u16)src)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return 0;
}
