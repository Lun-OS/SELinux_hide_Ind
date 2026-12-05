/*
 * status 页冻结。
 *
 * 快照取 live 节点的 20 字节原文，不做合成
 * （struct selinux_kernel_status，security.h:366-375，__packed 20 字节，
 * 4.19~6.6 双树逐字一致）：version / sequence / enforcing / policyload /
 * deny_unknown 五者天然自洽，不会出现「sequence 0 而 policyload 2」这类
 * 内核自身不可能产生的组合。
 *
 * 冻结写在 selinuxfs 自己的状态页上（selinux_kernel_status_page +
 * page_address）：read() 与 mmap() 都解析到该页，两条路径返回同一份字节。
 * 只换 .read 槽会让 mmap 看到真实序列，read/mmap 互相矛盾本身就是指纹。
 *
 * 节点读不到（6.1 起 __kernel_read 拒绝纯 .read 节点）→ 整体关闭冻结，
 * 节点保持原生行为，不做半冻结。
 */

#include "sehide.h"

static se_u8 g_frozen[20];
static int g_status_ready;
static void *g_read_slot;
static void *g_orig_status_read;
static void *g_status_va;

/*
 * 读 live status 节点的 20 字节原文（filp_open + kernel_read）。
 * 6.1 起 __kernel_read 强制 read_iter 且拒绝纯 .read 文件
 * （fs/read_write.c:422），selinuxfs 所有节点只有 .read —— 确定性失败，
 * 上层据此一次性停掉冻结，避免每轮巡检重复内核读。
 */
static int se_read_status_snapshot(se_u8 *buf)
{
    void *f;
    loff_t pos = 0;
    long n;

    if (!p_filp_open || !p_kernel_read || !p_filp_close)
        return -1;

    f = ((void *(*)(const char *, int, unsigned int))p_filp_open)
        ("/sys/fs/selinux/status", 0, 0);
    if (!f || !se_kptr_ok((se_u64)(se_ulong)f))
        return -2;

    n = ((long (*)(void *, void *, unsigned long, loff_t *))p_kernel_read)
        (f, buf, 20u, &pos);
    ((long (*)(void *, void *))p_filp_close)(f, 0);
    return n == 20 ? 0 : -3;
}

/*
 * 解析状态页的线性地址。
 * selinux_kernel_status_page() 只分配一次且从不释放（status.c），
 * page_address() 的结果随之固定，解析一次即可缓存。
 * 6.6 起 selinux_kernel_status_page() 取消 selinux_state 参数（state 全局
 * 单例化），之前版本要传 &selinux_state。
 */
static int se_status_page_resolve(void)
{
    void *page, *va;

    if (!p_status_page_fn || !p_page_address)
        return -1;
    if (kver >= VERSION(6, 6, 0)) {
        page = ((void *(*)(void))p_status_page_fn)();
    } else {
        if (!p_selinux_state)
            return -2;
        page = ((void *(*)(void *))p_status_page_fn)((void *)p_selinux_state);
    }
    if (!page)
        return -3;

    va = ((void *(*)(const void *))p_page_address)(page);
    if (!va)
        return -4;

    g_status_va = va;
    return 0;
}

/*
 * 把 g_frozen 写回内核状态页。
 * 读路径只剩一次 20 字节拷贝：不缓存地址时每次都要取 status_lock 并
 * 两次间接调用。回写本身不能省——策略重载会通过模块未拦截的路径推高
 * policyload。
 */
static int se_status_page_write(void)
{
    void *va = g_status_va;
    int rc;

    if (!va) {
        rc = se_status_page_resolve();
        if (rc)
            return rc;
        va = g_status_va;
        if (!va)
            return -4;
    }

    memcpy(va, g_frozen, 20u);
    return 0;
}

/*
 * .read 替换体：uid>=10000 返回冻结快照，uid<10000 透传原版。
 * ppos 是内核指针（指向 filp->f_pos），进程上下文直接读写。
 */
long se_status_read(void *file, char *ubuf, se_ulong count, se_u64 *ppos)
{
    se_u64 off;
    se_ulong n;

    if (g_status_ready && p_kuid &&
        ((se_u32 (*)(void))p_kuid)() >= 10000u) {
        /* 先刷新内核页再取快照：随后 mmap 看到的序列不会新于本次 read */
        se_status_page_write();
        off = *ppos;
        if (off >= 20u)
            return 0;
        n = count;
        if (n > 20u - (se_ulong)off)
            n = 20u - (se_ulong)off;
        if (compat_copy_to_user(ubuf, g_frozen + off, (int)n))
            return -14;   /* -EFAULT */
        *ppos = off + n;
        return (long)n;
    }

    return ((long (*)(void *, char *, se_ulong, se_u64 *))g_orig_status_read)
        (file, ubuf, count, ppos);
}

int se_status_ready(void)
{
    return g_status_ready;
}

int se_status_install(void)
{
    se_u32 v[5];
    se_u32 fo = 0;
    void *bak = 0;
    se_u64 chk = 0;
    int rc;

    if (g_status_ready)
        return 0;
    if (!p_status_ops || !p_sel_read_status || !p_kuid)
        return -1;
    if (!p_filp_open || !p_kernel_read || !p_filp_close)
        return -1;

    rc = se_read_status_snapshot(g_frozen);
    if (rc) {
        pr_info("sehide: status freeze off (snapshot rc=%d)\n", rc);
        /* -3 = 节点读失败/短读：6.1+ 的 __kernel_read 对纯 .read 节点是
         * 确定性失败 → -20 让调用方停止重试；open 失败（-2）才是挂载时序。 */
        return rc == -3 ? -20 : rc;
    }

    /* 内核不变式：version 恒 1、sequence 偶数（更新中为奇数）、
     * enforcing/deny_unknown 为布尔、policyload 至少 1（boot 载入一次）。 */
    memcpy(v, g_frozen, sizeof(v));
    if (v[0] != 1u || (v[1] & 1u) || v[2] > 1u || v[3] < 1u || v[4] > 1u) {
        pr_info("sehide: status snapshot rejected v=%u seq=%u enf=%u load=%u deny=%u\n",
                v[0], v[1], v[2], v[3], v[4]);
        return -4;
    }

    rc = se_status_page_write();
    if (rc) {
        pr_info("sehide: status page unreachable rc=%d, freeze skipped\n", rc);
        /* 符号缺失 / 无 selinux_state 是确定性降级；page 为空可能只是
         * selinux 尚未初始化，留给巡检重试。 */
        return (rc == -1 || rc == -2) ? -20 : rc;
    }

    /* .read 槽：fops 内值匹配原版 read 地址（write_op[] 门同手法） */
    if (!se_find_fn_field((se_u64)(se_ulong)p_status_ops,
                          (se_u64)p_sel_read_status, &fo))
        return -5;

    g_read_slot = (void *)((se_u8 *)(se_ulong)p_status_ops + (se_u64)fo);

    SE_FPHOOK(g_read_slot, (void *)se_status_read, &bak);
    if (se_kread(&chk, g_read_slot, 8) ||
        chk != (se_u64)(se_ulong)se_status_read) {
        pr_info("sehide: status read-slot write not applied\n");
        return -6;
    }
    g_orig_status_read = bak;
    g_status_ready = 1;
    pr_info("sehide: status frozen from live page seq=%u load=%u off=%u\n",
            v[1], v[3], fo);
    return 0;
}

/*
 * 卸载还原 .read 槽。状态页里留着安装期的 live 快照（g_frozen 就是安装前
 * 的原文），不再回写：模块卸载后节点读到的是「安装前那一刻」的真实值，
 * 重载策略推高的序列不会被倒退覆盖。
 */
void se_status_restore(void)
{
    void *bak = 0;
    se_u64 chk = 0;

    if (!g_status_ready)
        return;
    SE_FPHOOK(g_read_slot, g_orig_status_read, &bak);
    if (se_kread(&chk, g_read_slot, 8) ||
        chk != (se_u64)(se_ulong)g_orig_status_read)
        pr_info("sehide: status restore failed\n");
    else
        pr_info("sehide: status read-slot restored\n");
    g_status_ready = 0;
}
