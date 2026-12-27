/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 *
 * 分层：se_util / se_symbol / se_layout / se_policydb / se_rules /
 *   se_render / se_gate / se_bprm / se_recal / sehide_main
 */
#ifndef __SEHIDE_H
#define __SEHIDE_H

#include <compiler.h>
#include <kpmodule.h>
#include <kallsyms.h>
#include <kputils.h>
#include <common.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/err.h>

extern void *memcpy(void *dst, const void *src, unsigned long n);
extern void *memset(void *dst, int c, unsigned long n);
extern unsigned long strlen(const char *s);
extern int strncmp(const char *a, const char *b, unsigned long n);
extern char *strncpy(char *d, const char *s, unsigned long n);

typedef unsigned char se_u8;
typedef unsigned short se_u16;
typedef unsigned int se_u32;
typedef unsigned long long se_u64;
typedef unsigned long se_ulong;
typedef int se_s32;
typedef long long se_s64;

#define SE_PDB_BUF  2048u          /* 覆盖 4.19(488B) ~ 6.18(608B)，留余量 */
#define SE_POL_BUF  1024u          /* 影子策略容器（policydb + map 等） */
#define SE_STATE_BUF 512u          /* 临时 selinux_state 拷贝 */
#define SE_MAX_BIN  (64u << 20)
#define SE_MAGIC    0xf97cff8cu
#define SE_CTX_BUF  256u           /* struct context 前缀够用，留足余量 */
#define SECSID_NULL 0u
#define SE_AVD_BUF  64u
#define NSYM 35   /* syms[] 条目数；定长供跨文件 sizeof */

/* ------------------------------------------------------------------
 * 静态形状表。
 *
 * 每条分界都是相邻两个主线 tag 的源码逐字比对结果，取证与行号见
 * docs/selinux-hide/KPM-按内核版本静态形状表-20261111.md。
 * 不再做运行期形状探测：下面每个函数只按 kver 返回固定形状。
 *
 *   v4.20  string_to_context_struct 6 参 -> 5 参（删第 4 位 scontext_len；
 *          现已委托内核，无直调）
 *   v5.6   sidtab_search 变 static inline；sidtab_search_entry 出现
 *          （按符号存在性分派，不走版本号）
 *   v5.8   probe_kernel_read -> copy_from_kernel_nofault；symtab 指针 -> 内嵌
 *   v5.9   hashtab_search 变 .h inline（3 参带 key_params）
 *   v5.10  selinux_policy 容器化；security_get_permissions 首参 state -> policy
 *   v6.4   state 全局单例化：avc_denied / avc_has_perm / avc_ss_reset /
 *          security_read_policy / security_compute_av_user /
 *          security_context_str_to_sid 同时去掉首参（同一个改动）
 *   v6.13  avc_denied 插入 base_perm（8 参 -> 9 参）
 *   v6.17  policydb 增加 neveraudit_map
 *
 * 版本族 -> 调用 ABI 形状一览（这就是各版本「走几参」）：
 *   4.19.x 官方 : avc_denied 9 参带 state；read_policy 3 参；
 *                 avc_has_perm 6 参；avc_ss_reset 2 参；
 *                 string_to_context_struct 6 参（已委托，不再直调）；
 *                 sidtab_search 真函数；
 *                 hashtab_search 2 参；get_permissions 首参 state。
 *   4.20 - 5.5  : 同上，仅 string_to_context_struct 变 5 参（同样已委托）。
 *   5.6 - 5.7   : 同上，sidtab_search 变 inline -> 改用 sidtab_search_entry。
 *   5.8         : 同上，symtab 内嵌、uaccess 改名（返回类型不变，无 ABI 差异）。
 *   5.9         : 同上，hashtab_search 变 inline 3 参 -> 改用 symtab_search。
 *   5.10 - 6.3  : get_permissions 首参改 policy(L.container)。
 *                 6.1 属此族：avc_denied 仍是 9 参带 state。
 *   6.4 - 6.12  : state 全局单例化，上述六个函数同去首参；
 *                 avc_denied 8 参，avd 落在第 8 个参数槽。
 *   6.13 - 6.16 : avc_denied 9 参（插入 base_perm），avd 回第 9 槽。
 *   6.17+       : 同上，policydb 多 neveraudit_map（由布局标定处理）。
 *
 * 「按版本号写死」只覆盖无法委托的调用 ABI 形状。KPM 原有的 policydb
 * 数据布局标定（se_calibrate / strides[]）与符号解析（按符号存在性选
 * symtab_search/hashtab_search、sidtab_search/sidtab_search_entry）保持
 * 原样：它们不是 ABI 形状，换成版本号反而会被厂商回移树骗过。
 *
 * string_to_context_struct 不再直调 —— 它是依赖面里唯一「同版本号
 * 两种形状」的函数（Android common 把 v4.20 的删参改动带进 4.19；
 * 官方 4.19 全族 6 参，4.19.157 实机按六参递参即 Oops）。装机期解析
 * 统一经 security_secctx_to_secid 委托（LSM 包装层，security/security.c；
 * 3 参签名 4.19~6.18 恒定；其实现 selinux_secctx_to_secid 的 body 在 6.4
 * 因去 state 分段，但包装层形状不变）。单一产物覆盖全部版本。
 * ------------------------------------------------------------------ */
#define SE_KVER_51    VERSION(5, 1, 0)
#define SE_KVER_57    VERSION(5, 7, 0)
#define SE_KVER_510   VERSION(5, 10, 0)
#define SE_KVER_512   VERSION(5, 12, 0)
#define SE_KVER_58    VERSION(5, 8, 0)
#define SE_KVER_64    VERSION(6, 4, 0)
#define SE_KVER_613   VERSION(6, 13, 0)
#define SE_KVER_617   VERSION(6, 17, 0)

/* avc_denied 的三种参数形状（参数顺序逐字取自各 tag 的 avc.c） */
enum se_aden_shape {
    SE_ADEN_9S = 0,  /* <=6.3    (state, ssid, tsid, tclass, requested,
                                  driver, xperm, flags, avd) */
    SE_ADEN_8  = 1,  /* 6.4-6.12 (ssid, tsid, tclass, requested,
                                  driver, xperm, flags, avd) */
    SE_ADEN_9B = 2,  /* >=6.13   (ssid, tsid, tclass, requested, driver,
                                  base_perm, xperm, flags, avd) */
};

static inline enum se_aden_shape se_kver_aden(void)
{
    if (kver >= SE_KVER_613)
        return SE_ADEN_9B;
    if (kver >= SE_KVER_64)
        return SE_ADEN_8;
    return SE_ADEN_9S;
}

/* v6.4 前这一族函数都带 state 或 avc 指针首参；v6.4 起全局单例化后没有。 */
static inline int se_kver_has_state(void)
{
    return kver < SE_KVER_64;
}

/* fp_hook / strncpy_from_user 都走运行期解析，避免成为装载期的未定义符号 */
#define SE_FPHOOK(t, r, b) do { \
    if (p_fp_hook) \
        ((void (*)(void *, void *, void **))p_fp_hook)((t), (r), (b)); \
} while (0)

#define SE_STRNCPY_USER(d, s, n) \
    (p_strncpy_user ? ((long (*)(char *, const char *, long))p_strncpy_user)((d), (s), (n)) : -1L)

/* KernelPatch 私有符号表 API（base/hook.c、utils.c） */
extern unsigned long symbol_lookup_name(const char *name);

/* KSU sepol 批量命令码（userspace/ksud uapi/selinux.h，bindgen 取证 1:1） */
#define KSU_SEPOLICY_MAX_BATCH_SIZE (8U * 1024U * 1024U)
#define KSU_SEPOLICY_MAX_ARGS 5
#define KSU_SEPOLICY_CMD_NORMAL_PERM   1u
#define KSU_SEPOLICY_CMD_XPERM         2u
#define KSU_SEPOLICY_CMD_TYPE_STATE    3u
#define KSU_SEPOLICY_CMD_TYPE          4u
#define KSU_SEPOLICY_CMD_TYPE_ATTR     5u
#define KSU_SEPOLICY_CMD_ATTR          6u
#define KSU_SEPOLICY_CMD_TYPE_TRANSITION 7u
#define KSU_SEPOLICY_CMD_TYPE_CHANGE   8u
#define KSU_SEPOLICY_CMD_GENFSCON      9u
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW      1u
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY       2u
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW 3u
#define KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT  4u
#define KSU_SEPOLICY_SUBCMD_XPERM_ALLOW      1u
#define KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW 2u
#define KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT  3u
#define KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE 1u
#define KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE    2u
#define KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE 1u
#define KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER 2u

struct se_out {
    char *buf;
    se_u32 cap;
    se_u32 n;
};

struct sym_slot {
    const char *name;
    unsigned long addr;
    char matched[48];
};

struct walk_ctx {
    const char *base;
    se_ulong len;
    unsigned long addr;
};

struct bin_hdr {
    se_u32 vers;
    se_u32 perm_off;
    se_u32 perm_len;
    se_u32 sym_num;   /* 二进制头里的 sym_num */
    se_u32 np_off;    /* 8 个 nprim 值的起始偏移（紧跟 permissive_map 段之后） */
};

struct se_rule {
    const char *src;
    const char *cls;
    const char *p0, *p1, *p2, *p3, *p4;   /* p0 == 0 表示该类全部权限 */
};

/* struct av_decision 前缀（4.19~6.18 恒为 5 个 u32） */
struct se_avd {
    se_u32 allowed;
    se_u32 auditallow;
    se_u32 auditdeny;
    se_u32 seqno;
    se_u32 flags;
};

/* 标定结果（原单文件 L365-392 匿名 struct，命名以供跨文件共享） */
struct se_calib {
    int ok;
    se_u32 kver_major, kver_minor;
    se_u32 vers;          /* 二进制头里的 policyvers */
    se_u32 perm;          /* permissive_map 在 policydb 内偏移 */
    se_u32 lenoff;        /* len 在 policydb 内偏移 */
    se_u32 bin_len;
    se_u32 slot;          /* selinux_state 里第几个 8 字节是容器指针 */
    se_u32 pdb_off;       /* policydb 在容器内偏移 */
    void *container;
    void *sidtab;
    void *copy;           /* 自建副本的 policydb */
    void *copy_pol;       /* 副本所在影子策略容器（policydb 位于 +pdb_off） */
    int copy_pol_ok;      /* 影子容器已从 live 策略头拷贝成功 */
    void *pdb;
    se_u32 su_type;
    se_u32 probe_hits;

    /* 结构推导 */
    se_u32 sym_num;
    se_u32 nprim[9];
    se_u32 symtab_off;    /* symtab[0] 在 policydb 内偏移 */
    se_u32 symtab_stride; /* 16 = 4.x~5.7 指针形态，40 = 5.8（内嵌+FAT hashtab），24 = 5.9+ 内嵌形态 */
    se_u32 avtab_off;     /* te_avtab 在 policydb 内偏移 */
    se_u32 avtab_nel;
    se_u32 rules_ok;
    se_u32 rules_fail;
    se_u32 role_off;      /* 新增：role_val_to_struct 指针数组在 policydb 内偏移 */
};

extern struct se_calib L;

/* ---------------- 符号槽（定义 se_symbol.c） ---------------- */
extern unsigned long p_read_policy;
extern unsigned long p_pdb_read;
extern unsigned long p_eval_conds;   /* evaluate_cond_nodes（5.7+，复数版；更早用单数版） */
extern unsigned long p_eval_cond_node; /* evaluate_cond_node（4.19 单数版） */
extern unsigned long p_kwrite;       /* copy_to_kernel_nofault（门输出写内核页） */
extern unsigned long p_adenied;      /* avc_denied 最终地址（经 patch_config 链解析） */
extern unsigned long p_adenied_l3;   /* L3 直查 avc_denied（互证备用） */
extern unsigned long p_patch_text;   /* 内核 aarch64_insn_patch_text（挂载/卸载执行原语） */
extern unsigned long p_ahp;          /* avc_has_perm（决策面活体自检用） */
extern unsigned long p_pdb_destroy;
extern unsigned long p_kread;
extern unsigned long p_kvzalloc;
extern unsigned long p_kvfree;
extern unsigned long p_ebitmap_set;
extern unsigned long p_hashtab_ins;
extern unsigned long p_kthread_create_on_node;
extern unsigned long p_wake_up_process;
extern unsigned long p_kthread_should_stop;
extern unsigned long p_kthread_stop;
extern unsigned long p_msleep_interruptible;   /* blob 类型声明注入 live symtab */
extern unsigned long p_set_cpus_allowed_ptr;   /* kthread 绑核（调度隔离，4.19~6.6 core.c T 段实证） */
extern unsigned long p_flex_prealloc; /* type_attr_map_array 扩容（policydb_write 序列化安全） */
extern unsigned long p_flex_get;      /* 新槽定位（导出真函数，4.19 kallsyms T） */
extern unsigned long p_ctx_to_str;
extern unsigned long p_compute_av;
extern unsigned long p_write_op;
extern unsigned long p_sel_write_access;
extern unsigned long p_sel_write_context;
extern unsigned long p_bprm_sym;
extern unsigned long p_hook_heads;
extern unsigned long p_scall_table;
extern unsigned long p_scall_update;
extern unsigned long p_blob_sizes;
extern unsigned long p_fp_hook;
extern unsigned long p_strncpy_user;
extern unsigned long p_sidtab_to_sid;
extern unsigned long p_sidtab_search;   /* 4.19 sidtab_search（直返 context*） */
extern unsigned long p_sidtab_entry;    /* 5.6+ sidtab_search_entry；5.6/5.7 entry 无 hash（type@+12） */
extern unsigned long p_secclass_map;    /* 源 A 备用（自证后使用） */
extern unsigned long p_ksym_each;       /* KP 全表按名遍历（D 段可靠） */
extern unsigned long p_str2cls;         /* 内核 string_to_security_class（T 段） */
extern unsigned long p_str2av;          /* 内核 string_to_av_perm（T 段） */
extern unsigned long p_pdb_write;       /* policydb_write（T 段） */
extern unsigned long p_vmalloc_user;    /* vmalloc_user（T 段） */
extern unsigned long p_vfree;           /* vfree（T 段） */
extern unsigned long p_sel_open_policy; /* sel_open_policy（调用点自证锚） */
extern void *g_rp_mirror;               /* 特权读镜像（盖章前序列化存档） */
extern se_u32 g_rp_mirror_len;          /* 镜像有效长度；0=无效 */
extern unsigned long p_get_bit;
extern unsigned long p_cred_getsecid;
extern unsigned long p_secctx_to_sid;
extern unsigned long p_selinux_state;
extern unsigned long p_avtab_search;
extern unsigned long p_avtab_node_search;
extern unsigned long p_avtab_node_next;
extern unsigned long p_avtab_add;
extern unsigned long p_avtab_read;
extern unsigned long p_symtab_search;
extern unsigned long p_hashtab_search;
extern unsigned long p_get_perms;
extern unsigned long p_kfree;
extern unsigned long p_cond_compute_av;
extern unsigned long p_cond_compute_xperms;
extern unsigned long p_xperms_drivers;
extern unsigned long p_xperms_decision;
extern unsigned long p_sec_xperms_decision;
extern unsigned long p_eb_equal;      /* ebitmap_cmp / ebitmap_equal */
extern unsigned long p_eb_contains;   /* ebitmap_contains */
extern unsigned long p_hashtab_map;
extern unsigned long p_audit_start;
extern unsigned long p_audit_format;
extern unsigned long p_audit_end;
extern unsigned long p_ratelimit;
extern unsigned long p_avc_reset;
extern unsigned long p_avc_struct;
extern unsigned long p_avc_seqno;
extern unsigned long p_kp_hook;
extern unsigned long p_kp_unhook;
extern unsigned long p_kuid;

static inline se_u32 se_current_uid(void)
{
    return p_kuid ? ((se_u32 (*)(void))p_kuid)() : 0xffffffffu;
}

static inline int se_gate_privileged(void)
{
    return se_current_uid() < 10000u;
}

extern int g_uid_fast;
extern se_u32 g_uid_cred_off;
extern se_u32 g_uid_uid_off;
void se_query_uid_init(void);

/* 仅在 g_uid_fast 为真时调用；偏移已在 install 期校验。 */
static inline se_u32 se_query_uid_read_fast(void)
{
    se_ulong task, cred;

    __asm__ __volatile__("mrs %0, sp_el0" : "=r"(task));
    cred = *(volatile se_ulong *)(task + (se_ulong)g_uid_cred_off);
    return *(volatile se_u32 *)(cred + (se_ulong)g_uid_uid_off);
}
extern unsigned long p_set_sec_override;   /* 内核 set_security_override（组件域切轨） */

/* ---------------- se_avc.c（副本决策 / 虚拟 type） ---------------- */
extern unsigned long p_security_compute_av;
extern unsigned long p_sel_inode_setsecurity;
extern unsigned long p_sidtab_entry_force;
extern unsigned long p_sidtab_search_force;
extern unsigned long p_ctx_to_sid_force;
extern unsigned long p_capable;
extern unsigned long p_rcu_read_lock;
extern unsigned long p_rcu_read_unlock;
int se_avc_install(void);
void se_avc_uninstall(void);
int se_avc_ready(void);
int se_perm_tab_build(void);
int se_perm_tab_ready(void);
void se_copy_free_all(void);
/* se_compute.c：原生 MAC 判定复刻（只读副本 policydb） */
struct se_selinux_mapping {
    se_u16 value;
    se_u16 pad;
    se_u32 num_perms;
    se_u32 perms[32];
};

struct se_selinux_map {
    struct se_selinux_mapping *mapping;
    se_u16 size;
    se_u16 pad;
};

extern struct se_selinux_map g_se_map;

int se_compute_derive(void);
void se_compute_note_swap(void *pdb);
int se_compute_ready(void);
int se_compute_av_copy(void *pdb, void *sctx, void *tctx, se_u32 tclass,
                       struct se_avd *avd, void *xperms);
int se_compute_av_native(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                         struct se_avd *avd, void *xperms, se_u32 seqno,
                         se_u32 *st_out, se_u32 *tt_out, int *su_out,
                         int *tu_out);
int se_compute_xperms_native(se_u32 ssid, se_u32 tsid, se_u16 orig_tclass,
                             se_u8 driver, int has_base, se_u8 base_perm,
                             void *xpermd);
int se_copy_resolve_sid(void *copy, se_u32 sid, void **ctx_out,
                        void *scratch, se_u32 *type_out, int *unint);
/* 写劫持与内核文件读取 */
extern unsigned long p_sel_write_load;
extern unsigned long p_copy_from_user;
extern unsigned long p_filp_open;
extern unsigned long p_filp_close;
extern unsigned long p_kernel_read;
/* 影子页/坐标系重建：KP 内部全局（page_shift/linear_voffset/pgd_va）不在
 * KP 符号表（仅 KP_EXPORT_SYMBOL 进表，symbol.h:23 + kpimg.lds:89），KPM 引用即
 * unknown symbol 拒载 —— 坐标系改由 kallsyms 可见符号 + TCR/TTBR1 重建（se_shadow.c） */
extern unsigned long p_sel_load_ops;    /* selinuxfs sel_load_ops（System.map d 段实证） */
extern unsigned long p_vmalloc;
extern unsigned long p_vfree;
extern unsigned long p_stop_machine;
extern unsigned long p_gfp;             /* __get_free_pages */
extern unsigned long p_memstart;        /* arm64 memstart_addr（PHYS_OFFSET，memory.h:204） */
extern unsigned long p_kimage_voff;     /* arm64 kimage_voffset（memory.h:210） */
extern unsigned long p_swapper;         /* swapper_pg_dir */
extern unsigned long p_text;            /* _text（自证锚） */

extern struct sym_slot syms[NSYM];

/* ---------------- se_util.c ---------------- */
void se_o_c(struct se_out *o, char c);
void se_o_s(struct se_out *o, const char *s);
void se_o_dec(struct se_out *o, se_u32 v);
void se_o_hex(struct se_out *o, se_u64 v, se_u32 width);
void se_o_pad(struct se_out *o, const char *s, se_u32 width);
se_u32 se_rd32(const se_u8 *p);
se_u64 se_rd64(const se_u8 *p);
void se_wr32(se_u8 *p, se_u32 v);
void se_wr64(se_u8 *p, se_u64 v);
void *se_alloc(se_ulong size);
void se_free(void *p);
int se_kread(void *dst, const void *src, se_ulong n);
int se_kwrite(void *dst, const void *src, se_ulong n);
int se_kptr_ok(se_u64 v);
int se_streq(const char *a, const char *b);
int se_memeq(const void *a, const void *b, se_u32 n);
int se_parse3(char *buf, char **a, char **b, char **c);

/* ---------------- se_symbol.c ---------------- */
unsigned long se_sym(const char *name);
void se_sym_fill(struct sym_slot *s);
void se_bind_symbols(void);
int se_sym_set_state(unsigned long addr);   /* CTL0 注入 selinux_state 地址（KALLSYMS_ALL=n 机型） */

/* ---------------- se_layout.c ---------------- */
int se_read_policy(void **out, se_ulong *out_len);
int se_ebitmap_seg(const se_u8 *p, se_u32 avail, se_u32 *out);
int se_parse_hdr(const se_u8 *b, se_u32 blen, struct bin_hdr *h);
se_u32 se_pick_type(const se_u8 *b, const struct bin_hdr *h);
se_u8 *se_make_bprime(const se_u8 *b, se_u32 blen, const struct bin_hdr *h,
                      se_u32 type, int empty, se_u32 *out_len);
int se_pdb_read_copy(const se_u8 *bin, se_u32 blen, se_u8 *out, void *scratch);
int se_probe(const se_u8 *b, se_u32 blen, const se_u8 *bp, se_u32 bplen, se_u32 *off_out);
int se_anchor(const se_u8 *p, se_u32 vers, se_u32 *gap_out, se_u64 *len_out);
void *se_scan_pdb(void *base, se_u32 range, se_u32 blen, se_u32 *off_out, se_u32 *gap_out);
int se_locate(void);
int se_ctx_type(const char *s, se_u32 *type_out);
void *se_avnode_probe(void *h, const void *key);
int se_probe_avtab(void);
int se_off_from_caller(se_ulong caller, se_ulong callee, se_u32 max_bytes);
int se_find_caller_imm(se_ulong caller, se_ulong callee, se_u32 max_bytes,
                       se_u32 *out);
int se_te_avtab_from_code(void);
int se_scan_avtab(const se_u8 *copy);
int se_symtab_from_avtab(const se_u8 *copy);
void se_dump_pdb(const se_u8 *p);
int se_check_avtab(const se_u8 *copy);
int se_derive_layout(void);
int se_calibrate(void);
extern se_u8 g_su_ctx[SE_CTX_BUF];
extern int g_su_ctx_ok;
extern void *volatile g_seen_avtab;
extern void *g_avnode_orig;

/* ---------------- se_policydb.c ---------------- */
int se_set_permissive(void *policydb, se_u32 perm_off, se_u32 type);
void *se_sym_search(void *sym, const char *name);
int se_type_val(const char *name, se_u32 *out);
int se_type_val_at(void *pdb, const char *name, se_u32 *out);
int se_class_val(const char *name, se_u32 *out);
int se_class_val_at(void *pdb, const char *name, se_u32 *out);
void se_free_perms(char **perms, se_u32 n);
int se_perm_mask(const char *cls, const struct se_rule *r, se_u32 *out);
int se_perm_mask_name(void *pdb, const char *cls, const char *perm, se_u32 *out);
int se_class_perm_mask_at(void *pdb, const char *cls, const char *p0,
                          const char *p1, se_u32 *out);
int se_add_allow_at(void *pdb, se_u32 src, se_u32 tgt, se_u32 cls, se_u32 bits);
int se_clear_allow_at(void *pdb, se_u32 src, se_u32 tgt, se_u32 cls, se_u32 bits);

/* ---------------- se_policydb.c / se_avc.c 副本生命周期 ---------------- */
se_u32 se_sym_nprim(const se_u8 *pdb, se_u32 idx);
void se_retire_copy(void *fresh, void *fresh_base);
int se_native_state_make(void *pol_base, se_u8 *out);
se_u32 se_copy_attrs(void *pdb, se_u32 *out, se_u32 cap);
int se_copy_add_attr(void *pdb, se_u32 type, const char *attr_name);
int se_build_copy(void);
int se_stamp_rules(void *pdb);
int se_absorb_blob(const se_u8 *blob, se_u32 blen);
int se_load_worker_start(void);

/* ---------------- se_render.c ---------------- */
int se_ctx_to_sid(const char *s, se_u32 *sid_out);
int se_parse_ctx(char *buf, void *ctxbuf);
int se_parse_ctx_at(void *pdb, char *buf, void *ctxbuf);
int se_ctx_to_str(void *ctx, char *out, se_u32 outlen);
int se_compute_av(void *sctx, void *tctx, se_u32 tclass,
                  se_u32 *allowed, se_u32 *flags, se_u32 *avd5);
void se_selftest(void);
extern se_u32 g_avd[8];
const char *se_ctx_str(se_u32 sid, char *buf, se_u32 len);

/* ---------------- se_gate.c ---------------- */
long se_access_write(void *file, char *ubuf, se_ulong size);
int se_install_gate(void);
long se_context_write(void *file, char *ubuf, se_ulong size);
int se_install_gate_ctx(void);
long se_load_write(void *file, char *ubuf, se_ulong size);   /* 新增：/load 写门 */
int se_install_load_gate(void);                              /* 新增 */
void se_uninstall_gates(void);                               /* 卸载还原门槽位 */
void se_uninstall_hook(void);                                /* 卸载还原 bprm 钩子槽位 */

int se_install_read_gate(void);  /* /policy 读门——特权读策略答副本序列化 */
unsigned long se_sym_via_enum(const char *name);  /* KP 全表枚举解析（D 段可靠） */
int se_insn_pc_related(se_u32 inst);              /* PC 相关指令判定（决策面/读门共用） */
extern void *g_orig_access_write;
extern void *g_orig_context_write;
extern void *g_orig_load_write;

/* ---------------- se_bprm.c ---------------- */
int se_cred_is_su(se_u64 cred);
int se_off_is_cred(void *bprm, se_u32 off);
se_u32 se_derive_cred_off(void *bprm);
int se_bprm_wrap(void *bprm);
int se_find_fn_field(se_u64 base, se_u64 target, se_u32 *off_out);
int se_install_hook_early(void);   /* event 期原子安装（原 se_install_hook，scall 分支删） */
extern int (*g_orig_bprm)(void *bprm);
extern se_u32 g_cred_off;
extern se_u32 g_lbs_cred;
extern se_u32 g_su_sid;
extern int g_hook_done;
extern int g_install_fails;


extern se_u32 g_comp_type;      /* 组件域 type 值（live policydb symtab） */
extern se_u32 g_comp_sid;       /* 组件域 sid（secctx_to_sid 标定，切域写入值） */
extern const char *g_comp_ctx;  /* "u:r:magisk:s0" | "u:r:su:s0" */
extern const char *g_comp_tname;/* "magisk" | "su"（symtab 查名用） */

/* ---------------- se_patch.c（KP hotpatch 入口钩优先） ---------------- */
#define SE_HOT_PREFIX_MAX 5u
#define SE_HOT_TRAMP_N    12u
struct se_hot_hook {
    se_ulong target;
    se_u32 saved[SE_HOT_PREFIX_MAX];
    se_u32 n;
    int active;
};
int se_hotpatch_hook(struct se_hot_hook *h, void *target, void *replace,
                     void **backup, se_u32 *tramp, se_u32 tramp_words,
                     const char *tag);
void se_hotpatch_unhook(struct se_hot_hook *h, const char *tag);

/* ---------------- se_shadow.c（mkpms 式页分裂影子页） ---------------- */
int se_shadow_init(void);
int se_shadow_ready(void);
int se_shadow_hook(void *target, void *replace, void **backup);
void se_shadow_remove_all(void);
extern int g_shadow_installed;
extern int g_mm_ok;
extern int g_mm_page_shift;

/* ---------------- se_recal.c ---------------- */
int se_live_ok(void);
int se_comp_upgrade(void);   /* 生态域（magisk）出现时升级 g_comp_*，幂等 */
int se_cas32(volatile int *p, int oldv, int newv);
int se_recalibrate_light(void);
int se_recalibrate_full(void);
void se_avc_flush_after_recal(void);
void se_recalibrate(void);
/* 旗排水重活 kthread 化：门/bprm 只清旗，recal/comp 重活由 worker 执行 */
int se_recal_worker_start(void);
void se_recal_worker_stop(void);
int se_worker_pin(const char *tag, void *t);   /* kthread 绑大核（调度隔离） */
extern int g_recal_worker_ready;
extern int g_degraded;
extern volatile int g_recal_busy;
/* 决策面（avc_denied，RCU 读临界区，禁睡眠）只置旗，
 * 由门/bprm（进程上下文）代跑，自愈/探测晚一个周期。 */
extern volatile int g_recal_pending;   /* 1 = live 指纹失配，待 se_recalibrate */
extern volatile int g_comp_pending;    /* 1 = 组件域探测待办，待 se_comp_upgrade */
extern se_u32 g_recal_total;
extern int g_eco_loaded;   /* 生态重载已发生 */

/* ---------------- se_rules.c ---------------- */
long se_handle_sepolicy(const se_u8 *payload, se_u32 len);

/* ---------------- sehide_main.c ---------------- */
int se_install_engine(void);   /* 由 se_bprm_wrap 首触（进程上下文）调用 */

#endif /* __SEHIDE_H */
