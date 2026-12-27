/* SPDX-License-Identifier: GPL-2.0-or-later */
/* se_symbol：kallsyms/KP 符号解析 */
#include "sehide.h"

/* ---------------- 符号解析（含 LTO 变体） ---------------- */

int walk_cb(void *data, const char *name, struct module *mod, unsigned long addr)
{
    struct walk_ctx *ctx = data;
    se_ulong l;

    (void)mod;
    if (!name || !addr)
        return 0;

    l = strlen(name);
    if (l <= ctx->len || strncmp(name, ctx->base, ctx->len) != 0)
        return 0;
    if (name[ctx->len] != '.' && name[ctx->len] != '$')
        return 0;

    ctx->addr = addr;
    return 1;
}

/*
 * 三级符号解析链。
 *
 * 6.1 GKI 装机（fp_br21）实证：KP 填给 KPM 的 kallsyms_lookup_name 函数
 * 指针在 GKI 6.1.157 上失效（security_read_policy/selinux_state 解析出
 * 错误地址 -> security_read_policy 返回 -EINVAL -> 引擎 off），而 KP 自己
 * 的 kallsyms_lookup_name_by_suffix（start.c:212，先查 KP 符号表、再内核
 * kallsyms、后后缀扫描，内部已处理 6.1+ 的 kallsyms_on_each_symbol 签名
 * 差异）在同设备成功解析（capture 1.8MB blob 实证）。
 *
 * 三级顺序固定、谁通谁生效：
 *   L1  内核 kallsyms_lookup_name（KP 填的指针）—— 4.19 等一级命中；
 *   L2  内核 kallsyms_on_each_symbol 遍历 —— kver<6.4 启用。
 *       walk_cb 是 4 参回调（带 struct module *）；主线 v6.4 把回调改成
 *       3 参（4.19:178/5.10:207/6.1:290 均四参 verbatim，6.6:288 三参），
 *       故门限 = <6.4。旧注「6.1 无此符号」为误判：6.1 kallsyms.c:290
 *       存在 4 参版本（kernel/kallsyms.c 注释仅指模块遍历改走
 *       module_kallsyms_on_each_symbol），本机 6.1 树实证。
 *   L3  KP 的 kallsyms_lookup_name_by_suffix —— KP 符号表导出，
 *       KP 内部已做签名适配，GKI 6.x 实证可用。
 * 全失败返回 0（引擎照旧安全 off），任一级成功即用。
 */
static unsigned long p_ksym_by_suffix;   /* KP 的 kallsyms_lookup_name_by_suffix */
static int g_sym_diag;                   /* 一次性诊断计数 */
static int se_sym_lto_suffix(const char *name);   /* LTO 后缀枚举启用清单 */

unsigned long se_sym(const char *name)
{
    unsigned long addr;

    if (kallsyms_lookup_name) {
        addr = kallsyms_lookup_name(name);
        if (addr)
            return addr;
    }

    if (kver < SE_KVER_64 && kallsyms_on_each_symbol) {
        struct walk_ctx ctx;

        ctx.base = name;
        ctx.len = strlen(name);
        ctx.addr = 0;
        kallsyms_on_each_symbol(walk_cb, &ctx);
        if (ctx.addr)
            return ctx.addr;
    }

    if (p_ksym_by_suffix) {
        addr = ((unsigned long (*)(const char *))p_ksym_by_suffix)(name);
        if (addr) {
            if (g_sym_diag < 4) {
                g_sym_diag++;
                pr_info("sehide: sym '%s' resolved via KP suffix lookup\n", name);
            }
            return addr;
        }
    }

    /*
     * L1.5：LTO 数字后缀枚举。
     *
     * 6.1 GKI ThinLTO 把内核 static 符号重命名为 "<name>.<partition>"——
     * 本机实证 context_struct_compute_av -> "context_struct_compute_av.72"
     * （设备 kallsyms.txt t 段 verbatim），精确名与 .llvm 回退均不命中。
     * 6.1 kallsyms_on_each_symbol 实际存在（kallsyms.c:290 四参，旧注
     * 误判），此处枚举仅为 L1/L2 精确名与后缀遍历均未命中的兜底。
     *
     * 枚举 "<name>.0" .. "<name>.999" 走 KP 填的 kallsyms_lookup_name
     * （install 一次性，最坏 1000 次二分查询，微秒级）；命中即校验
     * 内核地址形态。只对显式登记的决策关键符号启用（最小侵入）。
     */
    if (kallsyms_lookup_name && se_sym_lto_suffix(name)) {
        /* KPM 无 libc：手工拼接 "<base>.<n>"（base 为登记表常量）。
         * KSYM_NAME_LEN 不可假设，缓冲按 kallsyms 上限 128 取。 */
        char buf[128];
        unsigned int n, m, bl;

        bl = 0;
        while (name[bl] && bl < sizeof(buf) - 12u) {
            buf[bl] = name[bl];
            bl++;
        }
        for (n = 0; n < 1000u; n++) {
            m = bl;
            buf[m++] = '.';
            if (n >= 100u) buf[m++] = (char)('0' + n / 100u);
            if (n >= 10u)  buf[m++] = (char)('0' + (n / 10u) % 10u);
            buf[m++] = (char)('0' + n % 10u);
            buf[m] = '\0';

            addr = kallsyms_lookup_name(buf);
            if (addr && ((se_ulong)addr >> 48) == 0xffffull) {
                if (g_sym_diag < 4) {
                    g_sym_diag++;
                    pr_info("sehide: sym '%s' resolved as '%s' via LTO suffix enum\n",
                            name, buf);
                }
                return addr;
            }
        }
        addr = 0;
    }

    if (g_sym_diag < 6) {
        g_sym_diag++;
        pr_info("sehide: sym '%s' unresolved (k=%llu oes=%llu sfx=%llu)\n",
                name, (se_u64)(se_ulong)kallsyms_lookup_name,
                (se_u64)(se_ulong)(kver < SE_KVER_510 ? kallsyms_on_each_symbol : 0),
                (se_u64)p_ksym_by_suffix);
    }
    return 0;
}

/* LTO 后缀枚举的启用清单——只登记"绑定失败即功能静默失效"的
 * 决策关键符号。本机实证：context_struct_compute_av MISSING 时
 * /access 特权查询整链 fallback 到出厂 live，su 域查任何服务
 * （package_service:find 等）deny —— apd/MT 的 pm 即此根因。 */
static const char *const se_lto_suffix_syms[] = {
    "context_struct_compute_av",
    "evaluate_cond_nodes",
    "security_compute_av",
    "selinux_inode_setsecurity",
    (char *)0,
};

static int se_sym_lto_suffix(const char *name)
{
    const char *const *p;

    for (p = se_lto_suffix_syms; *p; p++)
        if (se_streq(name, *p))          /* 项目规范：se_streq（se_util） */
            return 1;
    return 0;
}

/*
 * KP 全表按名枚举解析（D 段数据符号的可靠通道）。
 * se_sym 的 L1（kallsyms_lookup_name）对部分 D 段符号返回错地址
 * （security_read_policy / secclass_map / memstart_addr 装机
 * 实证同族），本函数经 KP 导出的 kallsyms_on_each_match_symbol
 * （start.c:148 KP_EXPORT_SYMBOL，全 kallsyms 表精确名匹配回调）取
 * 首个命中地址——内核官方机制确定调用，非扫描。调用方必须自行自证
 * （地址内容特征校验），错地址在本函数无法甄别。
 * 依赖 p_ksym_each 绑定；未绑定/枚举无命中返回 0。
 */
static int se_sym_enum_cb(void *data, unsigned long addr)
{
    *(unsigned long *)data = addr;
    return 1;                            /* 非 0 = 停止遍历（首命中） */
}

unsigned long se_sym_via_enum(const char *name)
{
    unsigned long addr = 0;

    if (!p_ksym_each || !name)
        return 0;
    ((int (*)(int (*)(void *, unsigned long), const char *, void *))
         p_ksym_each)(se_sym_enum_cb, name, &addr);
    if (addr && ((se_ulong)addr >> 48) != 0xffffull)
        return 0;                        /* 非内核地址形态：按失败处理 */
    return addr;
}

void se_sym_fill(struct sym_slot *s)
{
    s->addr = se_sym(s->name);
    s->matched[0] = '\0';
    if (s->addr)
        strncpy(s->matched, s->name, sizeof(s->matched) - 1);
}

/* ---------------- 平台层 ---------------- */

unsigned long p_read_policy;
unsigned long p_pdb_read;
unsigned long p_eval_conds;   /* evaluate_cond_nodes */
unsigned long p_eval_cond_node; /* evaluate_cond_node（4.19 单数版） */
unsigned long p_kwrite;       /* copy_to_kernel_nofault */
unsigned long p_adenied;      /* avc_denied 最终地址（经 patch_config 链解析） */
unsigned long p_adenied_l3;   /* L3 直查的 avc_denied（与 patch_config 互证备用） */
unsigned long p_patch_text;   /* 内核 aarch64_insn_patch_text（挂载/卸载执行原语） */
unsigned long p_ahp;          /* avc_has_perm（决策面活体自检用，全局 T 符号） */
unsigned long p_pdb_write;
unsigned long p_pdb_destroy;
unsigned long p_kread;
unsigned long p_kvzalloc;
unsigned long p_kvfree;
unsigned long p_ebitmap_set;
unsigned long p_hashtab_ins;
unsigned long p_kthread_create_on_node;
unsigned long p_wake_up_process;
unsigned long p_kthread_should_stop;
unsigned long p_kthread_stop;
unsigned long p_msleep_interruptible;
unsigned long p_set_cpus_allowed_ptr;
unsigned long p_flex_prealloc;
unsigned long p_flex_get;
unsigned long p_ctx_to_str;
unsigned long p_compute_av;
unsigned long p_sidtab_entry;
unsigned long p_secclass_map;   /* 源 A 备用（kallsyms D 段，带自证） */
unsigned long p_ksym_each;      /* KP kallsyms_on_each_match_symbol（全表按名遍历，D 段可靠） */
unsigned long p_str2cls;        /* 内核 string_to_security_class（policydb.c:1809，T 段） */
unsigned long p_str2av;         /* 内核 string_to_av_perm（policydb.c:1822，T 段） */
unsigned long p_pdb_write;      /* policydb_write（policydb.h:325，T 段——副本序列化） */
unsigned long p_vmalloc_user;   /* vmalloc_user（T 段，与原版 security_read_policy 同款分配） */
unsigned long p_vfree;          /* vfree（T 段） */
unsigned long p_sel_open_policy; /* sel_open_policy（T 段，读门调用点自证锚） */
unsigned long p_write_op;
unsigned long p_sel_write_access;
unsigned long p_sel_write_context;
unsigned long p_bprm_sym;
unsigned long p_hook_heads;
unsigned long p_scall_table;
unsigned long p_scall_update;
unsigned long p_blob_sizes;
unsigned long p_fp_hook;
unsigned long p_strncpy_user;

unsigned long p_sidtab_to_sid;
unsigned long p_sidtab_search;
unsigned long p_get_bit;
unsigned long p_cred_getsecid;
unsigned long p_secctx_to_sid;
unsigned long p_selinux_state;
unsigned long p_avtab_insert;
unsigned long p_avtab_search;
unsigned long p_avtab_node_search;
unsigned long p_avtab_node_next;
unsigned long p_cond_compute_av;
unsigned long p_cond_compute_xperms;
unsigned long p_xperms_drivers;
unsigned long p_xperms_decision;
unsigned long p_sec_xperms_decision;
unsigned long p_eb_equal;
unsigned long p_eb_contains;
unsigned long p_hashtab_map;
unsigned long p_audit_start;
unsigned long p_audit_format;
unsigned long p_audit_end;
unsigned long p_ratelimit;
unsigned long p_avtab_add;
unsigned long p_avtab_read;
unsigned long p_symtab_search;
unsigned long p_hashtab_search;
unsigned long p_get_perms;
unsigned long p_kfree;

/*
 * avc 缓存刷新（重载自愈的最后一步）。规律全部来自各版本源码核对：
 *   - avc_ss_reset：4.19/5.4/5.10/5.15/6.1/6.2/6.3 均为双参
 *     (struct selinux_avc *avc, u32 seqno)；v6.4 起单参 (u32 seqno)
 *     ——v-fix 复审 20261104：v6.4 tag 三处实测一致（avc_ss.h 声明 +
 *     services.c:2165 + selinuxfs.c:175 调用形态），旧注按 commit 归
 *     6.5 属误判（merge window 实为 6.4）。
 *   - 内部 avc_flush 的 avc_node_delete 自 4.19 到 6.12 一律 call_rcu
 *     异步释放，函数自身不 synchronize_rcu —— 进程上下文调用安全；
 *     真正不能碰的是 RCU 读临界区（从 KP event 线程调用会挂死第一屏）。
 *   - avc 指针：4.19~6.4 内核重载路径用 state->avc，而 selinux_avc_init
 *     就是 `*avc = &selinux_avc`（avc.c 文件级单例，static 但进 kallsyms
 *     b 段，4.19~6.12 各版均有）—— 所以传全局实例地址本身，
 *     不需要任何 selinux_state 结构偏移，版本无关。
 *   - seqno 传 0：内核自己就有这个用法（4.19 selinuxfs.c:179 setenforce
 *     路径 avc_ss_reset(state->avc, 0)），语义是"只清缓存、不推高
 *     latest_notif"，后续任何 avd->seqno 都能正常入缓存。
 */
unsigned long p_avc_reset;
unsigned long p_avc_struct;
unsigned long p_avc_seqno;

struct sym_slot syms[NSYM] = {
    { "selinux_state", 0, "" },
    { "security_read_policy", 0, "" },
    { "policydb_read", 0, "" },
    { "policydb_destroy", 0, "" },
    { "copy_from_kernel_nofault", 0, "" },
    { "probe_kernel_read", 0, "" },
    { "__kmalloc", 0, "" },
    { "ebitmap_set_bit", 0, "" },
    { "ebitmap_get_bit", 0, "" },
    { "security_cred_getsecid", 0, "" },
    { "security_secctx_to_secid", 0, "" },
    { "context_struct_to_string", 0, "" },
    { "context_struct_compute_av", 0, "" },
    { "write_op", 0, "" },
    { "sel_write_access", 0, "" },
    { "sel_write_context", 0, "" },
    { "sel_load_ops", 0, "" },
    { "selinux_bprm_creds_for_exec", 0, "" },
    { "selinux_bprm_set_creds", 0, "" },
    { "security_hook_heads", 0, "" },
    { "static_calls_table", 0, "" },
    { "__static_call_update", 0, "" },
    { "selinux_blob_sizes", 0, "" },
    { "sidtab_context_to_sid", 0, "" },
    { "avtab_search", 0, "" },
    { "avtab_search_node", 0, "" },
    { "avtab_insert_nonunique", 0, "" },
    { "avtab_read", 0, "" },
    { "symtab_search", 0, "" },
    { "hashtab_search", 0, "" },
    { "security_get_permissions", 0, "" },
    { "avc_ss_reset", 0, "" },
    { "selinux_avc", 0, "" },
    { "kfree", 0, "" },
    { "vfs_setxattr", 0, "" },
};

unsigned long p_kp_hook;
unsigned long p_kp_unhook;

/*
 * current_uid 也是 KernelPatch 导出符号（utils.c:172 KP_EXPORT_SYMBOL），
 * 内核 kallsyms 里没有，运行期从 KP 私表取（同 fp_hook 的教训）。
 * 门用它实现 LKM 的 uid 判据（selinux_hide.c:700/726：
 * `current_uid().val < 10000 && se_copy` 才走副本渲染）。
 * uid_t 即 u32（linux/types.h）。查不到时 p_kuid 为 0，门退化为
 * "服务所有 uid" —— 非特权本来就不可达这两个节点（neverallow 锁死），
 * 行为不变，只是少了这层防御性判据。
 */
unsigned long p_kuid;
unsigned long p_set_sec_override;   /* 组件域切轨用（设备 kallsyms T 实证） */
unsigned long p_security_compute_av;
unsigned long p_sel_inode_setsecurity;
unsigned long p_sidtab_entry_force;
unsigned long p_sidtab_search_force;
unsigned long p_ctx_to_sid_force;
unsigned long p_capable;
unsigned long p_rcu_read_lock;
unsigned long p_rcu_read_unlock;
/* 新增（改①②）：定义补齐（sehide.h 仅 extern） */
unsigned long p_sel_write_load;
unsigned long p_copy_from_user;
unsigned long p_filp_open;
unsigned long p_filp_close;
unsigned long p_kernel_read;

/* 影子页/坐标系（定义） */
unsigned long p_sel_load_ops;
unsigned long p_vmalloc;
unsigned long p_vfree;
unsigned long p_stop_machine;
unsigned long p_gfp;
unsigned long p_memstart;
unsigned long p_kimage_voff;
unsigned long p_swapper;
unsigned long p_text;

/* 新增：符号绑定自 sehide_init 抽出（原 L2967-3035，纯搬移 + 死符号清理 + 新增绑定） */

/*
 * selinux_state 手工注入通道（KALLSYMS_ALL=n 机型：D 段地址不进
 * kallsyms 表——kernel/kallsyms.c:373 覆盖 _etext 而非 _end，内核内
 * 任何表都没有该地址，软件无法回退）。地址来源 = 同版本内核带
 * KALLSYMS_ALL 的 System.map。正确性由下游标定自检兜底：se_locate
 * 扫 32 槽找 policydb 锚点（len/vers 与二进制同源互证）+ 唯一命中，
 * 错址 = 标定失败 = 引擎 off，fail-safe。
 */
static unsigned long g_st_override;

int se_sym_set_state(unsigned long addr)
{
    if ((addr >> 48u) != 0xffffu || addr == 0xfffffffffffffffful)
        return -1;                       /* 非内核地址形态 */
    if (L.ok)
        return -2;                       /* 已标定：地址已由锚点实证，不接受覆盖 */
    g_st_override = addr;
    p_selinux_state = addr;
    pr_info("sehide: selinux_state overridden to %016lx\n", addr);
    return 0;
}

void se_bind_symbols(void)
{
    unsigned int i;

    for (i = 0; i < NSYM; i++)
        se_sym_fill(&syms[i]);

    p_selinux_state  = se_sym("selinux_state");
    if (!p_selinux_state && g_st_override)
        p_selinux_state = g_st_override;   /* CTL0 注入优先（绑定先于注入时恒空） */
    p_read_policy    = se_sym("security_read_policy");
    p_pdb_read       = se_sym("policydb_read");
    /* 副本条件规则状态初始化原语。内核 security_load_policy 在
     * policydb_read 之后必调 evaluate_cond_nodes（services.c:3132）——
     * cond_node.curr_state 是运行时字段，策略二进制里没有；副本缺这一步
     * 则条件规则恒取 false 分支，非 su 特权查询的副本答案与 live 不一致。
     * 设备 kallsyms T 段全局符号（verbatim），同样登记 LTO 后缀枚举保险。 */
    p_eval_conds     = se_sym("evaluate_cond_nodes");
    /* 4.19/小米树无复数版（conditional.c:90 只有单数双参
     * evaluate_cond_node(p, node)），副本条件规则求值走 4.19 walker。 */
    p_eval_cond_node = se_sym("evaluate_cond_node");
    /* 门输出方向的安全写原语（transaction 的响应页是内核地址，
     * copy_to_user 对其必 EFAULT——与输入方向 strncpy_from_user 同源的错误，
     * 设备 kallsyms T 段全局 verbatim）。 */
    p_kwrite         = se_sym("copy_to_kernel_nofault");
    /* copy_to_kernel_nofault 是 v5.8 改名（旧名 probe_kernel_write），
     * 4.19 上查不到 → p_kwrite=0 → se_kwrite 恒 -1 → 门输出恒 fallback
     * （br_0713 定案：lspd addService SecurityException、find denied
     * flags=0 回落 live）。回退绑定与 p_kread 既有两级回退对称；
     * 4.19 mm/maccess.c:51 probe_kernel_write 三参同 ABI、0=成功。 */
    if (!p_kwrite)
        p_kwrite     = se_sym("probe_kernel_write");
    /* avc_denied 解析链。
     *
     * patch_config 是 kpimg 私有符号，KP 符号表（仅 KP_EXPORT）不可达
     * → patch_config 链只作互证源；p_ksym_by_suffix 在预构建 kpimg 上
     * 从未绑定（L3 保留代码路径，其他设备 KP 版本可能导出）。普通 L1
     * kallsyms_lookup_name 对内核 static 符号可用（context_struct_
     * compute_av.72 后缀枚举命中、avtab_insert_nonunique 直名命中），
     * L1 错地址案例是数据符号（security_read_policy/selinux_state）。
     * avc_denied 在 kallsyms 是无后缀裸名（kallsyms.txt + System.map
     * 双证）。解析链：主源 se_sym("avc_denied")（L1 直名），patch_config
     * 链降为互证源（可达即比对，不一致=0 拒挂）。最终正确性由 install
     * 的入口格式校验兜底（KP 补丁 LDR/BR/quad hook.c:309-316 verbatim）。 */
    {
        unsigned long aden = se_sym("avc_denied");
        unsigned long pc_sym = se_sym("patch_config");
        unsigned long pc_ptr = 0, aden_pc = 0;

        p_adenied = 0;
        if (aden && ((aden >> 48u) == 0xffffu)) {
            p_adenied = aden;
            pr_info("sehide: avc_denied via kallsyms %016lx\n", aden);
        }
        if (pc_sym && se_kptr_ok(pc_sym) &&
            !se_kread(&pc_ptr, (void *)pc_sym, 8) && se_kptr_ok(pc_ptr) &&
            !se_kread(&aden_pc, (void *)(pc_ptr + 88u), 8) && se_kptr_ok(aden_pc) &&
            ((aden_pc >> 48u) == 0xffffu)) {
            if (!p_adenied) {
                p_adenied = aden_pc;
                pr_info("sehide: avc_denied via patch_config %016lx\n", aden_pc);
            } else if (p_adenied != aden_pc) {
                pr_info("sehide: adenied sources disagree %016lx vs %016lx, refuse\n",
                        p_adenied, aden_pc);
                p_adenied = 0;
            }
        }
        if (!p_adenied)
            pr_info("sehide: avc_denied unresolved via all paths\n");
    }
    /* KP replace 地址不走符号表（kpimg 私有符号不可达，装机实测），
     * 由 install 从 avc_denied 入口的 KP 补丁内嵌 quad 反推
     * （hook.c:309-316 格式 verbatim，内核形态校验）。 */
    p_patch_text     = se_sym("aarch64_insn_patch_text");
    p_ahp            = se_sym("avc_has_perm");

    p_pdb_destroy    = se_sym("policydb_destroy");
    p_kread          = se_sym("copy_from_kernel_nofault");
    if (!p_kread)
        p_kread      = se_sym("probe_kernel_read");
    p_kvzalloc       = se_sym("__kmalloc");
    if (!p_kvzalloc)
        p_kvzalloc   = se_sym("__kmalloc_noprof");   /* 6.12+ 改名 */
    p_ebitmap_set    = se_sym("ebitmap_set_bit");
    p_hashtab_ins    = se_sym("hashtab_insert");
    p_kthread_create_on_node = se_sym("kthread_create_on_node");
    p_wake_up_process        = se_sym("wake_up_process");
    p_kthread_should_stop    = se_sym("kthread_should_stop");
    p_kthread_stop           = se_sym("kthread_stop");
    p_msleep_interruptible   = se_sym("msleep_interruptible");  /* ss/hashtab.c 非静态，kallsyms T */
    /* set_cpus_allowed_ptr：sched/core.c 全局 T（4.19:1125 / 5.10:2080 /
     * 6.1:2985 / 6.6:3223 实证）。缺符号 = 不绑核，行为同旧版。 */
    p_set_cpus_allowed_ptr   = se_sym("set_cpus_allowed_ptr");
    p_flex_prealloc  = se_sym("flex_array_prealloc");  /* 设备 kallsyms T 实证 */
    p_flex_get       = se_sym("flex_array_get");       /* 同上 */
    p_get_bit        = se_sym("ebitmap_get_bit");
    p_cred_getsecid  = se_sym("security_cred_getsecid");
    p_secctx_to_sid  = se_sym("security_secctx_to_secid");
    p_ctx_to_str     = se_sym("context_struct_to_string");
    p_compute_av     = se_sym("context_struct_compute_av");
    p_write_op       = se_sym("write_op");
    p_sel_write_access = se_sym("sel_write_access");
    p_sel_write_context = se_sym("sel_write_context");
    p_sel_write_load  = se_sym("sel_write_load");   /* 改②：/load 写门目标 */
    p_bprm_sym       = se_sym("selinux_bprm_creds_for_exec");
    if (!p_bprm_sym)
        p_bprm_sym   = se_sym("selinux_bprm_set_creds");
    p_hook_heads     = se_sym("security_hook_heads");
    p_scall_table    = se_sym("static_calls_table");
    p_scall_update   = se_sym("__static_call_update");
    p_blob_sizes     = se_sym("selinux_blob_sizes");
    /*
     * fp_hook 是 KernelPatch 的 API（base/fphook.c:220 KP_EXPORT_SYMBOL），
     * 不在这台内核的 kallsyms 里，只能用 KP 的符号表查。以前用 se_sym 查
     * 内核符号表，永远拿到 0，于是 SE_FPHOOK 全是空操作 —— 两道 gate 和
     * bprm 钩子都"装上了"但什么都没改。这是 4.19 上最隐蔽的一处。
     */
    p_fp_hook        = symbol_lookup_name("fp_hook");
    p_strncpy_user   = se_sym("compat_strncpy_from_user");
    if (!p_strncpy_user)
        p_strncpy_user = se_sym("strncpy_from_user");
    p_sidtab_to_sid  = se_sym("sidtab_context_to_sid");
    /* 决策面副本查询的 sid→type 原语。4.19 sidtab_search 直返
     * struct context *（sidtab.c:109，全局符号）；5.10+ 改名
     * sidtab_search_entry 返回 entry（context 在 entry+8，sidtab.h:20-28
     * verbatim）。两者都按 kallsyms T 绑定，调用方按 kver 选形。 */
    p_sidtab_search  = se_sym("sidtab_search");
    p_sidtab_entry   = se_sym("sidtab_search_entry");
    /* 源 A 备用（se_perm_tab_build 内带 "security"/"process"
     * 自证——本机 L1 对 D 段符号的错地址在此拦截）。 */
    p_secclass_map   = se_sym("secclass_map");
    p_avtab_search   = se_sym("avtab_search");
    p_avtab_node_search = se_sym("avtab_search_node");
    p_avtab_node_next = se_sym("avtab_search_node_next");
    p_cond_compute_av = se_sym("cond_compute_av");
    p_cond_compute_xperms = se_sym("cond_compute_xperms");
    p_xperms_drivers = se_sym("services_compute_xperms_drivers");
    p_xperms_decision = se_sym("services_compute_xperms_decision");
    p_sec_xperms_decision = se_sym("security_compute_xperms_decision");
    p_eb_equal = se_sym("ebitmap_cmp");
    if (!p_eb_equal)
        p_eb_equal = se_sym("ebitmap_equal");   /* 6.14+ 改名 */
    p_eb_contains = se_sym("ebitmap_contains");
    p_hashtab_map = se_sym("hashtab_map");
    p_audit_start = se_sym("audit_log_start");
    p_audit_format = se_sym("audit_log_format");
    p_audit_end = se_sym("audit_log_end");
    p_ratelimit = se_sym("printk_ratelimit");
    p_avtab_add      = se_sym("avtab_insert_nonunique");
    p_avtab_read     = se_sym("avtab_read");
    p_symtab_search  = se_sym("symtab_search");
    p_hashtab_search = se_sym("hashtab_search");
    /*
     * avc 刷新两件套。selinux_avc 是 avc.c 的文件级 static 实例（4.19~6.12
     * 各版都存在，kallsyms b 段可查），avc_ss_reset 的内核重载路径
     * (state->avc, ...) 里 state->avc == &selinux_avc（selinux_avc_init），
     * 所以直接传它的地址、不依赖任何 selinux_state 布局偏移。
     */
    p_avc_reset      = se_sym("avc_ss_reset");
    p_avc_struct     = se_sym("selinux_avc");
    p_avc_seqno      = se_sym("avc_policy_seqno");
    p_get_perms      = se_sym("security_get_permissions");
    p_kfree          = se_sym("kfree");
    p_security_compute_av = se_sym("security_compute_av");
    p_sel_inode_setsecurity = se_sym("selinux_inode_setsecurity");
    p_sidtab_entry_force = se_sym("sidtab_search_entry_force");
    p_sidtab_search_force = se_sym("sidtab_search_force");
    p_ctx_to_sid_force = se_sym("security_context_to_sid_force");
    p_capable = se_sym("capable");
    p_rcu_read_lock = se_sym("__rcu_read_lock");
    p_rcu_read_unlock = se_sym("__rcu_read_unlock");
    p_copy_from_user = se_sym("copy_from_user");
    if (!p_copy_from_user)
        p_copy_from_user = se_sym("_copy_from_user");
    if (!p_copy_from_user)
        /* 4.19 arm64：copy_from_user 是 static inline，kallsyms 只有汇编
         * 底层 __arch_copy_from_user（T 可见，带 .fixup 异常表——坏页返回
         * 剩余字节数而非 Oops）。调用方（se_load_write）必须先做用户区间
         * 粗校验，见 se_gate.c。 */
        p_copy_from_user = se_sym("__arch_copy_from_user");
    p_filp_open      = se_sym("filp_open");
    p_filp_close     = se_sym("filp_close");
    p_kernel_read    = se_sym("kernel_read");   /* 改①：批量规则文件读取 */
    p_kvfree         = se_sym("kvfree");
    if (!p_kvfree)
        p_kvfree     = p_kfree;

    /* 影子页/坐标系重建所需的符号：memstart_addr（memory.h:204 PHYS_OFFSET）、
     * kimage_voffset（memory.h:210）、_text 为数据/代码符号，需
     * CONFIG_KALLSYMS_ALL=y；swapper_pg_dir 为链接脚本顶层符号，部分构建/配置
     * 下不在 kallsyms，se_shadow 改由 TTBR1 反推 pgd，仅在其可查时做额外自检。
     * 4.19 上由 se_sym 运行期判定，核心符号绑不到则影子页子系统拒绝启用。 */
    p_sel_load_ops   = se_sym("sel_load_ops");
    p_vmalloc        = se_sym("vmalloc");
    if (!p_vmalloc)
        p_vmalloc    = se_sym("vmalloc_noprof");     /* 6.12+ 改名 */
    p_vfree          = se_sym("vfree");
    p_sel_open_policy = se_sym("sel_open_policy");
    p_stop_machine   = se_sym("stop_machine");
    p_gfp            = se_sym("__get_free_pages");
    if (!p_gfp)
        p_gfp        = se_sym("get_free_pages_noprof");  /* 6.12+ 改名 */
    p_memstart       = se_sym("memstart_addr");
    p_kimage_voff    = se_sym("kimage_voffset");
    p_swapper        = se_sym("swapper_pg_dir");
    p_text           = se_sym("_text");

    /* KernelPatch 自己的符号要走 KP 的符号表，内核 kallsyms 里没有 */
    p_kp_hook        = symbol_lookup_name("hook");
    p_kp_unhook      = symbol_lookup_name("unhook");
    p_kuid           = symbol_lookup_name("current_uid");
    /* KP 全表按名遍历 API（start.c:161 KP_EXPORT_SYMBOL，内部
     * 已处理 6.1 的 nomod 签名）——D 段数据符号的可靠解析通道
     * （L1 对 secclass_map 返回错地址，br_2317 scm rc=-3 实锤）。 */
    p_ksym_each      = symbol_lookup_name("kallsyms_on_each_match_symbol");
    /* 副本翻译表构建的内核函数（policydb.c 非 static 导出，
     * policydb.h:387-388 extern；T 段——装机 kallsyms br_0618 verbatim 可见）。
     * 语义（6.1 policydb.c:1809/1822 verbatim）：类名→cladatum->value、
     * 权限名→1<<(perdatum->value-1)；第一参数=struct policydb *，传副本。 */
    p_str2cls        = se_sym("string_to_security_class");
    p_str2av         = se_sym("string_to_av_perm");
    p_pdb_write      = se_sym("policydb_write");
    p_vmalloc_user   = se_sym("vmalloc_user");
    if (!p_vmalloc_user)
        p_vmalloc_user = se_sym("vmalloc_user_noprof");  /* 6.12+ 改名 */
    p_vfree          = se_sym("vfree");
    p_sel_open_policy = se_sym("sel_open_policy");
    /* symbol_lookup_name 只搜 KP 自有符号表（base/symbol.c
     * symbol_start..symbol_end），不搜内核 kallsyms——set_security_override
     * 不在 KP 表（装机 symbol=0 实证）。改走 se_sym（内核
     * kallsyms_lookup_name -> kallsyms_on_each_symbol 回退链）。 */
    p_set_sec_override = se_sym("set_security_override");
    /* KP 的后缀解析器（KP_EXPORT_SYMBOL，KP 符号表必有）——
     * GKI 6.x 上 kallsyms_lookup_name 函数指针失效时的第三级回退 */
    p_ksym_by_suffix = symbol_lookup_name("kallsyms_lookup_name_by_suffix");
    pr_info("sehide: kp hook=%016lx unhook=%016lx current_uid=%016lx\n",
            p_kp_hook, p_kp_unhook, p_kuid);
}

