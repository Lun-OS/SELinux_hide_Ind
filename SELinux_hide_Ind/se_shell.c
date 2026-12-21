/*
 * se_shell.c — 新增文件类型兼容：固定承载壳 su_key。
 *
 * 不维护类型名白名单：特权组件 setxattr("security.selinux") 传入的目标类型
 * 若 live 策略不认识、副本策略认识，则视为被劫持注入的新文件类型，改写为
 * live 合法的 su_key。拒绝期由 se_decision.c 对 su_key 直接放行。
 */

#include "sehide.h"

#define SE_SHELL_PREFIX "u:object_r:"
#define SE_SHELL_PREFIX_LEN 11u

static void *g_orig_vfs_setxattr;

se_u32 g_shell_sid;
se_u32 g_shell_type;
se_u32 g_shell_user;
se_u32 g_shell_role;
int    g_shell_on;

static int se_shell_type_injected(const char *tname)
{
    se_u32 tmp;

    if (!tname || !tname[0] || !L.ok || !L.pdb || !L.copy)
        return 0;
    /* live 已认识该类型：不是注入类型，保持原样。 */
    if (se_type_val_at(L.pdb, tname, &tmp) == 0)
        return 0;
    /* 仅副本新增的类型才允许寄生到 su_key；未知类型 fail-closed。 */
    if (se_type_val_at(L.copy, tname, &tmp) != 0)
        return 0;
    return 1;
}

static int se_rewrite_selinux_ctx(const void *value, se_ulong size,
                                  char *out, se_ulong *out_len)
{
    const char *v = (const char *)value;
    se_u32 i, n = 0, colon[3] = {0, 0, 0}, ncolon = 0;
    se_u32 ts, te, tlen, o;
    char tname[SE_SHELL_NAME_MAX];

    if (!v || size < 8u || size >= SE_SHELL_CTX_MAX)
        return 0;
    while (n < size && v[n])
        n++;
    if (n < 8u)
        return 0;
    for (i = 0; i < n && ncolon < 3u; i++) {
        if (v[i] == ':')
            colon[ncolon++] = i;
    }
    if (ncolon < 2u)
        return 0;
    ts = colon[1] + 1u;
    te = (ncolon >= 3u) ? colon[2] : n;
    tlen = te - ts;
    if (!tlen || tlen >= SE_SHELL_NAME_MAX)
        return 0;
    memcpy(tname, v + ts, tlen);
    tname[tlen] = 0;
    if (!se_shell_type_injected(tname))
        return 0;
    o = ts + 6u + (se_u32)(size - te);
    if (o >= SE_SHELL_CTX_MAX)
        return 0;
    memcpy(out, v, ts);
    memcpy(out + ts, "su_key", 6u);
    if (te < size)
        memcpy(out + ts + 6u, v + te, (se_ulong)(size - te));
    *out_len = o;
    return 1;
}

static int se_shell_should_rewrite(const char *name, const void *value,
                                   se_ulong size, char *buf, se_ulong *olen)
{
    if (!g_shell_on || !name || !value || !size ||
        size >= SE_SHELL_CTX_MAX || !se_streq(name, "security.selinux"))
        return 0;
    if (!p_kuid || ((se_u32 (*)(void))p_kuid)() >= 10000u)
        return 0;
    return se_rewrite_selinux_ctx(value, size, buf, olen);
}

typedef int (*se_vfs_setxattr5_t)(void *, const char *, const void *,
                                  se_ulong, int);
typedef int (*se_vfs_setxattr6_t)(void *, void *, const char *, const void *,
                                  se_ulong, int);

static int se_vfs_setxattr_hook(void *a0, void *a1, void *a2, void *a3,
                                void *a4, void *a5)
{
    char buf[SE_SHELL_CTX_MAX];
    se_ulong olen = 0;

    if (!g_orig_vfs_setxattr)
        return -1;
    if (kver >= SE_KVER_512) {
        se_vfs_setxattr6_t orig = (se_vfs_setxattr6_t)g_orig_vfs_setxattr;
        const char *name = (const char *)a2;
        const void *val = (const void *)a3;
        se_ulong size = (se_ulong)a4;
        int flags = (int)(se_ulong)a5;

        if (se_shell_should_rewrite(name, val, size, buf, &olen))
            return orig(a0, a1, name, buf, olen, flags);
        return orig(a0, a1, name, val, size, flags);
    } else {
        se_vfs_setxattr5_t orig = (se_vfs_setxattr5_t)g_orig_vfs_setxattr;
        const char *name = (const char *)a1;
        const void *val = (const void *)a2;
        se_ulong size = (se_ulong)a3;
        int flags = (int)(se_ulong)a4;

        if (se_shell_should_rewrite(name, val, size, buf, &olen))
            return orig(a0, name, buf, olen, flags);
        return orig(a0, name, val, size, flags);
    }
}

static int se_shell_ctx_addr(se_u32 sid, se_u64 *ctxp)
{
    if (!sid || !L.sidtab)
        return -1;
    if (p_sidtab_entry) {
        se_u64 entry;
        se_u32 type_off = (kver >= SE_KVER_58) ? 16u : 12u;

        entry = ((se_u64 (*)(void *, se_u32))p_sidtab_entry)(L.sidtab, sid);
        if (!entry || !se_kptr_ok(entry))
            return -1;
        *ctxp = entry + (se_u64)type_off - 8u;
    } else if (p_sidtab_search) {
        *ctxp = ((se_u64 (*)(void *, se_u32))p_sidtab_search)(L.sidtab, sid);
        if (!*ctxp || !se_kptr_ok(*ctxp))
            return -1;
    } else {
        return -1;
    }
    return se_kptr_ok(*ctxp) ? 0 : -1;
}

static int se_shell_ctx_read(se_u32 sid, se_u32 *user, se_u32 *role,
                             se_u32 *type, se_u32 *len, se_u64 *strp)
{
    se_u64 ctx = 0;
    se_u8 hdr[16];

    if (se_shell_ctx_addr(sid, &ctx) ||
        se_kread(hdr, (void *)(se_ulong)ctx, sizeof(hdr)))
        return -1;
    if (user)
        *user = se_rd32(hdr + 0u);
    if (role)
        *role = se_rd32(hdr + 4u);
    if (type)
        *type = se_rd32(hdr + 8u);
    if (len)
        *len = se_rd32(hdr + 12u);
    if (strp) {
        se_u64 sp = 0;

        if (se_kread(&sp, (void *)(se_ulong)(ctx + 64u), 8u))
            return -1;
        *strp = sp;
    }
    return 0;
}

static int se_shell_uninterpreted_is_injected(const char *s)
{
    const char *p;
    char tname[SE_SHELL_NAME_MAX];
    se_u32 i = 0;

    if (strncmp(s, SE_SHELL_PREFIX, SE_SHELL_PREFIX_LEN))
        return 0;
    p = s + SE_SHELL_PREFIX_LEN;
    while (p[i] && p[i] != ':' && p[i] != 0 && i < SE_SHELL_NAME_MAX - 1u) {
        tname[i] = p[i];
        i++;
    }
    if (!i || i >= SE_SHELL_NAME_MAX - 1u || p[i] != ':')
        return 0;
    tname[i] = 0;
    return se_shell_type_injected(tname);
}

int se_shell_sid_is(se_u32 sid, se_u32 *user, se_u32 *role, se_u32 *type)
{
    se_u32 u = 0, r = 0, t = 0, len = 0;
    se_u64 strp = 0;

    if (!sid || !g_shell_type)
        return 0;
    if (sid == g_shell_sid) {
        if (user)
            *user = g_shell_user;
        if (role)
            *role = g_shell_role;
        if (type)
            *type = g_shell_type;
        return 1;
    }
    if (se_shell_ctx_read(sid, &u, &r, &t, &len, &strp))
        return 0;
    if (len == 0) {
        if (t && t == g_shell_type && r == g_shell_role) {
            if (user)
                *user = u;
            if (role)
                *role = r;
            if (type)
                *type = t;
            return 1;
        }
        return 0;
    }
    if (!strp || !se_kptr_ok(strp))
        return 0;
    {
        char buf[SE_SHELL_NAME_MAX + 16u];

        memset(buf, 0, sizeof(buf));
        if (se_kread(buf, (void *)(se_ulong)strp, sizeof(buf) - 1u))
            return 0;
        if (!se_shell_uninterpreted_is_injected(buf))
            return 0;
    }
    if (user)
        *user = 0;
    if (role)
        *role = 0;
    if (type)
        *type = 0;
    return 1;
}

static int se_shell_init_sid(void)
{
    static const char shell_ctx[] = "u:object_r:su_key:s0";
    se_u32 sid = 0, u = 0, r = 0, t = 0, len = 0;

    if (p_secctx_to_sid)
        ((int (*)(const char *, se_u32, se_u32 *))p_secctx_to_sid)
            (shell_ctx, (se_u32)strlen(shell_ctx), &sid);
    if (!sid && se_ctx_to_sid(shell_ctx, &sid))
        return -1;
    if (!sid)
        return -1;
    if (se_shell_ctx_read(sid, &u, &r, &t, &len, 0) ||
        len != 0 || !u || !r || !t)
        return -2;
    g_shell_sid = sid;
    g_shell_user = u;
    g_shell_role = r;
    g_shell_type = t;
    return 0;
}

void se_shell_recalibrate(void)
{
    if (!g_shell_on)
        return;
    if (se_shell_init_sid()) {
        g_shell_on = 0;
        g_shell_sid = 0;
        g_shell_type = 0;
        g_shell_user = 0;
        g_shell_role = 0;
        pr_info("sehide: shell recalibrate failed, shell off\n");
    }
}

int se_shell_install(void)
{
    void *bak = 0;
    int rc;

    if (g_shell_on)
        return 0;
    if (!se_decision_ready() || !L.ok || !L.pdb || !L.copy)
        return -1;
    if (!p_vfs_setxattr || !p_kp_hook || !p_kp_unhook || !p_secctx_to_sid ||
        !p_kuid)
        return -2;
    if (!p_sidtab_entry && !p_sidtab_search)
        return -3;
    if (se_shell_init_sid())
        return -4;

    rc = ((int (*)(void *, void *, void **))p_kp_hook)
             ((void *)(se_ulong)p_vfs_setxattr,
              (void *)se_vfs_setxattr_hook, &bak);
    if (rc || !bak) {
        pr_info("sehide: shell vfs_setxattr hook failed rc=%d\n", rc);
        return -5;
    }
    g_orig_vfs_setxattr = bak;
    g_shell_on = 1;
    pr_info("sehide: shell compat on sid=%u type=%u user=%u role=%u\n",
            g_shell_sid, g_shell_type, g_shell_user, g_shell_role);
    return 0;
}

void se_shell_uninstall(void)
{
    if (!g_shell_on)
        return;
    g_shell_on = 0;
    if (p_kp_unhook && p_vfs_setxattr)
        ((void (*)(void *))p_kp_unhook)((void *)(se_ulong)p_vfs_setxattr);
    g_orig_vfs_setxattr = 0;
    pr_info("sehide: shell compat off\n");
}
