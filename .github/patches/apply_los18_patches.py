#!/usr/bin/env python3
"""Surgically apply Android 11 (LineageOS 18.1) core kernel backports from virgo onto PA23 3.4.113."""
import os
import re
import sys

VIRGO = sys.argv[1]


def patch_file(path, fn):
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        old = f.read()
    new = fn(old)
    assert new != old, f"No change applied to {path}!"
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(new)
    print(f"Patched {path} OK")


# 1. include/linux/prctl.h
def patch_prctl_h(s):
    if "PR_SET_NO_NEW_PRIVS" in s:
        return s + "\n"
    add = """
#define PR_SET_NO_NEW_PRIVS 38
#define PR_GET_NO_NEW_PRIVS 39

#define PR_CAP_AMBIENT 47
# define PR_CAP_AMBIENT_IS_SET 1
# define PR_CAP_AMBIENT_RAISE 2
# define PR_CAP_AMBIENT_LOWER 3
# define PR_CAP_AMBIENT_CLEAR_ALL 4
"""
    assert "#endif /* _LINUX_PRCTL_H */" in s
    return s.replace("#endif /* _LINUX_PRCTL_H */", add + "\n#endif /* _LINUX_PRCTL_H */", 1)


patch_file("include/linux/prctl.h", patch_prctl_h)


# 2. include/linux/sched.h
def patch_sched_h(s):
    assert "\tseccomp_t seccomp;" in s
    s = s.replace("\tseccomp_t seccomp;", "\tstruct seccomp seccomp;", 1)
    if "task_no_new_privs" not in s:
        marker = "/* Per-process atomic flags. */"
        assert marker in s
        nnp = """/* Per-process atomic flags. */
#define PFA_NO_NEW_PRIVS 0\t/* May not gain new privileges. */

static inline bool task_no_new_privs(struct task_struct *p)
{
\treturn test_bit(PFA_NO_NEW_PRIVS, &p->atomic_flags);
}

static inline void task_set_no_new_privs(struct task_struct *p)
{
\tset_bit(PFA_NO_NEW_PRIVS, &p->atomic_flags);
}"""
        s = s.replace(marker, nnp, 1)
    if "mmget_still_valid(" not in s:
        mmput_anchor = "extern int mmput(struct mm_struct *);"
        assert mmput_anchor in s
        s = s.replace(
            mmput_anchor,
            "static inline bool mmget_still_valid(struct mm_struct *mm)\n{\n\treturn likely(!mm->core_state);\n}\n\n" + mmput_anchor,
            1,
        )
    return s


patch_file("include/linux/sched.h", patch_sched_h)


# 3. include/linux/ptrace.h
def patch_ptrace_h(s):
    if "PTRACE_EVENT_SECCOMP" not in s:
        m = re.search(r"(#define\s+PTRACE_EVENT_EXIT\s+6[^\n]*\n)", s)
        assert m, "PTRACE_EVENT_EXIT not found"
        s = s.replace(m.group(1), m.group(1) + "#define PTRACE_EVENT_SECCOMP\t7\n", 1)
    if "PTRACE_O_TRACESECCOMP" not in s:
        m = re.search(r"(#define\s+PTRACE_O_TRACEEXIT[^\n]*\n)", s)
        assert m, "PTRACE_O_TRACEEXIT not found"
        s = s.replace(m.group(1), m.group(1) + "#define PTRACE_O_TRACESECCOMP\t(1 << PTRACE_EVENT_SECCOMP)\n", 1)
    if "PT_TRACE_SECCOMP" not in s:
        m = re.search(r"(#define\s+PT_TRACE_EXIT[^\n]*\n)", s)
        assert m, "PT_TRACE_EXIT not found"
        s = s.replace(m.group(1), m.group(1) + "#define PT_TRACE_SECCOMP\tPT_EVENT_FLAG(PTRACE_EVENT_SECCOMP)\n", 1)
    return s


patch_file("include/linux/ptrace.h", patch_ptrace_h)


# 4. include/linux/security.h
def patch_security_h(s):
    if "LSM_UNSAFE_NO_NEW_PRIVS" not in s:
        m = re.search(r"(#define\s+LSM_UNSAFE_PTRACE_CAP[^\n]*\n)", s)
        assert m, "LSM_UNSAFE_PTRACE_CAP not found"
        s = s.replace(m.group(1), m.group(1) + "#define LSM_UNSAFE_NO_NEW_PRIVS\t8\n", 1)
    return s


patch_file("include/linux/security.h", patch_security_h)


# 5. include/linux/audit.h & kernel/auditsc.c
def patch_audit_h(s):
    assert "extern void __audit_seccomp(unsigned long syscall);" in s
    s = s.replace(
        "extern void __audit_seccomp(unsigned long syscall);",
        "extern void __audit_seccomp(unsigned long syscall, long signr, int code);",
        1,
    )
    assert "static inline void audit_seccomp(unsigned long syscall)" in s
    s = s.replace(
        "static inline void audit_seccomp(unsigned long syscall)\n{\n\tif (unlikely(!audit_dummy_context()))\n\t\t__audit_seccomp(syscall);",
        "static inline void audit_seccomp(unsigned long syscall, long signr, int code)\n{\n\tif (unlikely(!audit_dummy_context()))\n\t\t__audit_seccomp(syscall, signr, code);",
        1,
    )
    assert "#define audit_seccomp(i) do { ; } while (0)" in s
    s = s.replace(
        "#define audit_seccomp(i) do { ; } while (0)",
        "#define audit_seccomp(i,s,c) do { ; } while (0)",
        1,
    )
    return s


patch_file("include/linux/audit.h", patch_audit_h)


def patch_auditsc_c(s):
    assert "void __audit_seccomp(unsigned long syscall)" in s
    s = s.replace(
        "void __audit_seccomp(unsigned long syscall)",
        "void __audit_seccomp(unsigned long syscall, long signr, int code)",
        1,
    )
    s = s.replace(
        'audit_log_abend(ab, "seccomp", SIGKILL);',
        'audit_log_abend(ab, "seccomp", signr);',
        1,
    )
    return s


patch_file("kernel/auditsc.c", patch_auditsc_c)


# 6. kernel/fork.c
def patch_fork_c(s):
    if "#include <linux/seccomp.h>" not in s:
        assert "#include <linux/hugetlb.h>" in s
        s = s.replace("#include <linux/hugetlb.h>", "#include <linux/hugetlb.h>\n#include <linux/seccomp.h>", 1)
    if "put_seccomp_filter(tsk);" not in s:
        assert "\tfree_task_struct(tsk);" in s
        s = s.replace("\tfree_task_struct(tsk);", "\tput_seccomp_filter(tsk);\n\tfree_task_struct(tsk);", 1)
    if "tsk->seccomp.filter = NULL;" not in s:
        assert "\ttsk->stack = ti;" in s
        s = s.replace(
            "\ttsk->stack = ti;",
            "\ttsk->stack = ti;\n#ifdef CONFIG_SECCOMP\n\ttsk->seccomp.filter = NULL;\n#endif",
            1,
        )
    if "static void copy_seccomp(" not in s:
        copy_fn = """static void copy_seccomp(struct task_struct *p)
{
#ifdef CONFIG_SECCOMP
\tassert_spin_locked(&current->sighand->siglock);
\tget_seccomp_filter(current);
\tp->seccomp = current->seccomp;
\tif (task_no_new_privs(current))
\t\ttask_set_no_new_privs(p);
\tif (p->seccomp.mode != SECCOMP_MODE_DISABLED)
\t\tset_tsk_thread_flag(p, TIF_SECCOMP);
#endif
}

"""
        assert "SYSCALL_DEFINE1(set_tid_address" in s
        s = s.replace("SYSCALL_DEFINE1(set_tid_address", copy_fn + "SYSCALL_DEFINE1(set_tid_address", 1)
    if "copy_seccomp(p);" not in s:
        anchor = "\tspin_lock(&current->sighand->siglock);\n"
        assert anchor in s
        s = s.replace(anchor, anchor + "\tcopy_seccomp(p);\n", 1)
    return s


patch_file("kernel/fork.c", patch_fork_c)


# 7. kernel/sys.c
def patch_sys_c(s):
    assert "error = prctl_set_seccomp(arg2);" in s
    s = s.replace("error = prctl_set_seccomp(arg2);", "error = prctl_set_seccomp(arg2, (char __user *)arg3);", 1)
    if "PR_SET_NO_NEW_PRIVS" not in s:
        idx = s.index("case PR_SET_SECCOMP:")
        anchor = "\n\t\tdefault:\n\t\t\terror = -EINVAL;"
        def_idx = s.index(anchor, idx) + 1
        nnp_cases = """\t\tcase PR_SET_NO_NEW_PRIVS:
\t\t\tif (arg2 != 1 || arg3 || arg4 || arg5)
\t\t\t\treturn -EINVAL;
\t\t\ttask_set_no_new_privs(current);
\t\t\tbreak;
\t\tcase PR_GET_NO_NEW_PRIVS:
\t\t\tif (arg2 || arg3 || arg4 || arg5)
\t\t\t\treturn -EINVAL;
\t\t\treturn task_no_new_privs(current) ? 1 : 0;
"""
        s = s[:def_idx] + nnp_cases + s[def_idx:]
    return s


patch_file("kernel/sys.c", patch_sys_c)


# 8. include/linux/syscalls.h
def patch_syscalls_h(s):
    add = ""
    if "sys_seccomp(" not in s:
        add += "asmlinkage long sys_seccomp(unsigned int op, unsigned int flags, const char __user *uargs);\n"
    if "sys_getrandom(" not in s:
        add += "asmlinkage long sys_getrandom(char __user *buf, size_t count, unsigned int flags);\n"
    if "sys_memfd_create(" not in s:
        add += "asmlinkage long sys_memfd_create(const char __user *uname_ptr, unsigned int flags);\n"
    assert add, "syscalls already present"
    assert "#endif" in s
    ridx = s.rindex("#endif")
    return s[:ridx] + add + "\n" + s[ridx:]


patch_file("include/linux/syscalls.h", patch_syscalls_h)


# 9. mm/shmem.c (memfd_create)
def patch_shmem_c(s):
    v = open(os.path.join(VIRGO, "mm/shmem.c"), "r", encoding="utf-8", errors="surrogateescape").read()
    s_idx = v.index("#define MFD_NAME_PREFIX")
    e_idx = v.index("\n#endif /* CONFIG_TMPFS */", s_idx)
    memfd_block = "\n#ifdef CONFIG_TMPFS\n" + v[s_idx:e_idx] + "\n#endif /* CONFIG_TMPFS */\n"
    if "#include <uapi/linux/memfd.h>" not in s:
        s = s.replace(
            "#include <linux/shmem_fs.h>",
            "#include <linux/shmem_fs.h>\n#include <linux/syscalls.h>\n#include <uapi/linux/memfd.h>",
            1,
        )
    if "SYSCALL_DEFINE2(memfd_create" not in s:
        s = s + memfd_block
    return s


patch_file("mm/shmem.c", patch_shmem_c)


# 10. fs/proc/base.c (timerslack_ns)
def patch_proc_base_c(s):
    v = open(os.path.join(VIRGO, "fs/proc/base.c"), "r", encoding="utf-8", errors="surrogateescape").read()
    s_idx = v.index("static ssize_t timerslack_ns_write(")
    e_idx = v.index("/*\n * /proc/pid/fd needs", s_idx)
    block = v[s_idx:e_idx].replace(
        'seq_printf(m, "%llu\\n", p->timer_slack_ns);',
        'seq_printf(m, "%llu\\n", (unsigned long long)p->timer_slack_ns);',
    )
    if "timerslack_ns_write" not in s:
        anchor = "/*\n * /proc/pid/fd needs"
        assert anchor in s
        s = s.replace(anchor, block + anchor, 1)
    if '"timerslack_ns"' not in s:
        reg_line = '\tREG("timerslack_ns", S_IRUGO|S_IWUGO, proc_pid_set_timerslack_ns_operations),\n'
        anchor2 = '\tREG("oom_score_adj",'
        assert anchor2 in s
        s = s.replace(anchor2, reg_line + anchor2)
    return s


patch_file("fs/proc/base.c", patch_proc_base_c)


# 11. security/selinux/hooks.c (guard F_OFD_* absent in PA23 fcntl.h)
def patch_selinux_hooks_c(s):
    target = "\tcase F_OFD_GETLK:\n\tcase F_OFD_SETLK:\n\tcase F_OFD_SETLKW:\n"
    if target in s and "#ifdef F_OFD_GETLK" not in s:
        s = s.replace(target, "#ifdef F_OFD_GETLK\n" + target + "#endif\n", 1)
    return s


patch_file("security/selinux/hooks.c", patch_selinux_hooks_c)


# 12. fs/stat.c: allow fstat() on O_PATH file descriptors (required by Android 11 Bionic realpath())
def patch_stat_c(s):
    old = "int vfs_fstat(unsigned int fd, struct kstat *stat)\n{\n\tint fput_needed;\n\tstruct file *f = fget_light(fd, &fput_needed);"
    new = "int vfs_fstat(unsigned int fd, struct kstat *stat)\n{\n\tint fput_needed;\n\tstruct file *f = fget_raw_light(fd, &fput_needed);"
    assert old in s, "vfs_fstat fget_light anchor not found"
    return s.replace(old, new, 1)


patch_file("fs/stat.c", patch_stat_c)


# 13. include/linux/capability.h: add CAP_BLOCK_SUSPEND (36)
def patch_capability_h(s):
    if "CAP_BLOCK_SUSPEND" in s:
        return s + "\n"
    old = "#define CAP_LAST_CAP         CAP_WAKE_ALARM"
    new = "#define CAP_BLOCK_SUSPEND    36\n\n#define CAP_LAST_CAP         CAP_BLOCK_SUSPEND"
    assert old in s, "CAP_LAST_CAP anchor not found"
    return s.replace(old, new, 1)


patch_file("include/linux/capability.h", patch_capability_h)


# 14. include/linux/cred.h: add cap_ambient & cap_ambient_invariant_ok() for PR_CAP_AMBIENT
def patch_cred_h(s):
    if "cap_ambient;" not in s:
        anchor = "\tkernel_cap_t\tcap_bset;\t/* capability bounding set */\n"
        assert anchor in s, "cap_bset anchor not found"
        s = s.replace(anchor, anchor + "\tkernel_cap_t\tcap_ambient;\t/* Ambient capability set */\n", 1)
    if "cap_ambient_invariant_ok(" not in s:
        anchor2 = "/**\n * get_new_cred - Get a reference on a new set of credentials"
        assert anchor2 in s, "get_new_cred anchor not found"
        fn = """static inline bool cap_ambient_invariant_ok(const struct cred *cred)
{
\treturn cap_issubset(cred->cap_ambient,
\t\t\t    cap_intersect(cred->cap_permitted,
\t\t\t\t\t  cred->cap_inheritable));
}

"""
        s = s.replace(anchor2, fn + anchor2, 1)
    return s


patch_file("include/linux/cred.h", patch_cred_h)


# 15. fs/exec.c: propagate NO_NEW_PRIVS to bprm->unsafe
def patch_exec_c(s):
    if "LSM_UNSAFE_NO_NEW_PRIVS" in s:
        return s + "\n"
    anchor = "\t\t\tbprm->unsafe |= LSM_UNSAFE_PTRACE;\n\t}\n"
    assert anchor in s, "LSM_UNSAFE_PTRACE anchor not found"
    add = "\n\tif (task_no_new_privs(current))\n\t\tbprm->unsafe |= LSM_UNSAFE_NO_NEW_PRIVS;\n"
    return s.replace(anchor, anchor + add, 1)


patch_file("fs/exec.c", patch_exec_c)


# 16. kernel/events/core.c: fix botched CVE backport in PA23 where __perf_remove_from_context
# expects struct remove_event* while perf_remove_from_context/perf_retry_remove passed struct perf_event*
# (causes instant NULL deref in init[1] during Android 11 TestPerfEventSelinux!)
def patch_perf_core_c(s):
    old_retry = """#ifdef CONFIG_SMP
static void perf_retry_remove(struct perf_event *event)
{
\tint up_ret;
\t/*
\t * CPU was offline. Bring it online so we can
\t * gracefully exit a perf context.
\t */
\tup_ret = cpu_up(event->cpu);
\tif (!up_ret)
\t\t/* Try the remove call once again. */
\t\tcpu_function_call(event->cpu, __perf_remove_from_context,
\t\t\t\t  event);
\telse
\t\tpr_err("Failed to bring up CPU: %d, ret: %d\\n",
\t\t       event->cpu, up_ret);
}
#else
static void perf_retry_remove(struct perf_event *event)
{
}
#endif"""
    new_retry = """#ifdef CONFIG_SMP
static void perf_retry_remove(struct remove_event *rep)
{
\tstruct perf_event *event = rep->event;
\tint up_ret;
\t/*
\t * CPU was offline. Bring it online so we can
\t * gracefully exit a perf context.
\t */
\tup_ret = cpu_up(event->cpu);
\tif (!up_ret)
\t\t/* Try the remove call once again. */
\t\tcpu_function_call(event->cpu, __perf_remove_from_context,
\t\t\t\t  rep);
\telse
\t\tpr_err("Failed to bring up CPU: %d, ret: %d\\n",
\t\t       event->cpu, up_ret);
}
#else
static void perf_retry_remove(struct remove_event *rep)
{
}
#endif"""
    assert old_retry in s, "perf_retry_remove anchor not found"
    s = s.replace(old_retry, new_retry, 1)

    old_rm = """static void __ref perf_remove_from_context(struct perf_event *event)
{
\tstruct perf_event_context *ctx = event->ctx;
\tstruct task_struct *task = ctx->task;
\tint ret;

\tlockdep_assert_held(&ctx->mutex);

\tif (!task) {
\t\t/*
\t\t * Per cpu events are removed via an smp call and
\t\t * the removal is always successful.
\t\t */
\t\tret = cpu_function_call(event->cpu, __perf_remove_from_context,
\t\t\t\t\tevent);
\t\tif (ret == -ENXIO)
\t\t\tperf_retry_remove(event);
\t\treturn;
\t}

retry:
\tif (!task_function_call(task, __perf_remove_from_context, event))
\t\treturn;"""
    new_rm = """static void __ref perf_remove_from_context(struct perf_event *event)
{
\tstruct perf_event_context *ctx = event->ctx;
\tstruct task_struct *task = ctx->task;
\tstruct remove_event re = {
\t\t.event = event,
\t\t.detach_group = true,
\t};
\tint ret;

\tlockdep_assert_held(&ctx->mutex);

\tif (!task) {
\t\t/*
\t\t * Per cpu events are removed via an smp call and
\t\t * the removal is always successful.
\t\t */
\t\tret = cpu_function_call(event->cpu, __perf_remove_from_context,
\t\t\t\t\t&re);
\t\tif (ret == -ENXIO)
\t\t\tperf_retry_remove(&re);
\t\treturn;
\t}

retry:
\tif (!task_function_call(task, __perf_remove_from_context, &re))
\t\treturn;"""
    assert old_rm in s, "perf_remove_from_context anchor not found"
    s = s.replace(old_rm, new_rm, 1)
    return s


patch_file("kernel/events/core.c", patch_perf_core_c)


# 17. drivers/usb/gadget/android.c: match virgo f_fs.c acquire/release dev callbacks
def patch_android_usb_c(s):
    old_cb = """static int functionfs_check_dev_callback(const char *dev_name)
{
\treturn 0;
}"""
    new_cb = """static void *functionfs_acquire_dev_callback(const char *dev_name)
{
\treturn 0;
}

static void functionfs_release_dev_callback(struct ffs_data *ffs_data)
{
}"""
    assert old_cb in s, "functionfs_check_dev_callback anchor not found"
    return s.replace(old_cb, new_cb, 1)


patch_file("drivers/usb/gadget/android.c", patch_android_usb_c)


# 18. arch/arm/Kconfig: define HAVE_ARCH_SECCOMP_FILTER & SECCOMP_FILTER so CONFIG_SECCOMP_FILTER=y sticks
def patch_arm_kconfig(s):
    if "config SECCOMP_FILTER" in s:
        return s + "\n"
    anchor = "config CC_STACKPROTECTOR\n"
    assert anchor in s, "config CC_STACKPROTECTOR anchor not found"
    add = """config HAVE_ARCH_SECCOMP_FILTER
\tdef_bool y

config SECCOMP_FILTER
\tbool "Enable seccomp filter (BPF) for Android 11 libminijail"
\tdepends on HAVE_ARCH_SECCOMP_FILTER && SECCOMP && NET
\tdefault y

"""
    return s.replace(anchor, add + anchor, 1)


patch_file("arch/arm/Kconfig", patch_arm_kconfig)


# 19. Enable kernel/time/alarmtimer.o and namespace 4 symbols that collide with legacy drivers/rtc/alarm.c
def patch_time_makefile(s):
    assert "#alarmtimer.o" in s, "#alarmtimer.o anchor not found in kernel/time/Makefile"
    return s.replace("#alarmtimer.o", "alarmtimer.o", 1)


patch_file("kernel/time/Makefile", patch_time_makefile)

for _p in ("include/linux/alarmtimer.h", "kernel/time/alarmtimer.c", "fs/timerfd.c"):
    def _rename_alarm(s):
        for old_sym, new_sym in (
            ("alarm_init", "posix_alarm_init"),
            ("alarm_try_to_cancel", "posix_alarm_try_to_cancel"),
            ("alarm_cancel", "posix_alarm_cancel"),
            ("set_power_on_alarm", "posix_set_power_on_alarm"),
        ):
            s = re.sub(r"\b" + old_sym + r"\b", new_sym, s)
        return s
    patch_file(_p, _rename_alarm)


# 20. net/wireless/nl80211.c: include NL80211_ATTR_MAC in nl80211_send_iface (required by Android 11 wificond)
def patch_nl80211_c(s):
    if "NLA_PUT(msg, NL80211_ATTR_MAC, ETH_ALEN, dev->dev_addr);" in s:
        return s + "\n"
    anchor = "\tNLA_PUT_U32(msg, NL80211_ATTR_IFTYPE, dev->ieee80211_ptr->iftype);\n"
    assert anchor in s, "NL80211_ATTR_IFTYPE anchor not found in net/wireless/nl80211.c"
    return s.replace(
        anchor,
        anchor + "\tNLA_PUT(msg, NL80211_ATTR_MAC, ETH_ALEN, dev->dev_addr);\n",
        1,
    )


patch_file("net/wireless/nl80211.c", patch_nl80211_c)


# 21. FRA_UID_RANGE (enum 20) support for Android 11 netd IPv4/IPv6 routing rules
def patch_linux_fib_rules_h(s):
    if "FRA_UID_RANGE" in s:
        return s + "\n"
    anchor1 = "enum {\n\tFRA_UNSPEC,"
    assert anchor1 in s, "FRA_UNSPEC anchor not found"
    s = s.replace(
        anchor1,
        "struct fib_rule_uid_range {\n\t__u32\t\tstart;\n\t__u32\t\tend;\n};\n\n" + anchor1,
        1,
    )
    anchor2 = "\tFRA_UID_END,\n\t__FRA_MAX\n"
    assert anchor2 in s, "FRA_UID_END anchor not found"
    s = s.replace(anchor2, "\tFRA_UID_END,\n\tFRA_UID_RANGE,\n\t__FRA_MAX\n", 1)
    return s


patch_file("include/linux/fib_rules.h", patch_linux_fib_rules_h)


def patch_net_fib_rules_h(s):
    if "FRA_UID_RANGE" in s:
        return s + "\n"
    anchor = "\t[FRA_UID_END]\t= { .type = NLA_U32 }\n"
    assert anchor in s, "FRA_UID_END policy anchor not found"
    return s.replace(
        anchor,
        "\t[FRA_UID_END]\t= { .type = NLA_U32 }, \\\n"
        "\t[FRA_UID_RANGE]\t= { .len = sizeof(struct fib_rule_uid_range) }\n",
        1,
    )


patch_file("include/net/fib_rules.h", patch_net_fib_rules_h)


def patch_core_fib_rules_c(s):
    if "FRA_UID_RANGE" in s:
        return s + "\n"
    # a) fib_nl_newrule
    anchor_new = """\tif (tb[FRA_UID_START] || tb[FRA_UID_END]) {
\t\tif (tb[FRA_UID_START] && tb[FRA_UID_END]) {
\t\t\trule->uid_start = fib_nl_uid(tb[FRA_UID_START]);
\t\t\trule->uid_end = fib_nl_uid(tb[FRA_UID_END]);
\t\t}
\t\tif (!uid_valid(rule->uid_start) ||
\t\t    !uid_valid(rule->uid_end) ||
\t\t    !uid_lte(rule->uid_start, rule->uid_end))
\t\tgoto errout_free;
\t}"""
    assert anchor_new in s, "fib_nl_newrule UID anchor not found"
    add_new = anchor_new + """ else if (tb[FRA_UID_RANGE]) {
\t\tstruct fib_rule_uid_range *r_uid = nla_data(tb[FRA_UID_RANGE]);
\t\trule->uid_start = r_uid->start;
\t\trule->uid_end = r_uid->end;
\t\tif (!uid_valid(rule->uid_start) ||
\t\t    !uid_valid(rule->uid_end) ||
\t\t    !uid_lte(rule->uid_start, rule->uid_end))
\t\t\tgoto errout_free;
\t}"""
    s = s.replace(anchor_new, add_new, 1)

    # b) fib_nl_delrule
    anchor_del = """\t\tif (tb[FRA_UID_END] &&
\t\t    !uid_eq(rule->uid_end, fib_nl_uid(tb[FRA_UID_END])))
\t\t\tcontinue;"""
    assert anchor_del in s, "fib_nl_delrule UID anchor not found"
    add_del = anchor_del + """

\t\tif (tb[FRA_UID_RANGE]) {
\t\t\tstruct fib_rule_uid_range *r_uid = nla_data(tb[FRA_UID_RANGE]);
\t\t\tif (!uid_eq(rule->uid_start, r_uid->start) ||
\t\t\t    !uid_eq(rule->uid_end, r_uid->end))
\t\t\t\tcontinue;
\t\t}"""
    s = s.replace(anchor_del, add_del, 1)

    # c) fib_nlmsg_size
    anchor_sz = "\t\t\t + nla_total_size(4); /* FRA_UID_END */"
    assert anchor_sz in s, "fib_nlmsg_size UID anchor not found"
    s = s.replace(
        anchor_sz,
        "\t\t\t + nla_total_size(4) /* FRA_UID_END */\n"
        "\t\t\t + nla_total_size(sizeof(struct fib_rule_uid_range)); /* FRA_UID_RANGE */",
        1,
    )

    # d) fib_nl_fill_rule
    anchor_fill = """\tif (uid_valid(rule->uid_end))
\t     nla_put_uid(skb, FRA_UID_END, rule->uid_end);"""
    assert anchor_fill in s, "fib_nl_fill_rule UID anchor not found"
    add_fill = anchor_fill + """

\tif (uid_valid(rule->uid_start) && uid_valid(rule->uid_end)) {
\t\tstruct fib_rule_uid_range r_uid = {
\t\t\t.start = rule->uid_start,
\t\t\t.end = rule->uid_end,
\t\t};
\t\tNLA_PUT(skb, FRA_UID_RANGE, sizeof(r_uid), &r_uid);
\t}"""
    s = s.replace(anchor_fill, add_fill, 1)
    return s


patch_file("net/core/fib_rules.c", patch_core_fib_rules_c)


# 22. arch/arm/mach-msm/clock-8974.c: 17 MHz GP1 MCLK + 78.qcom,camera clock lookup for Sharp 303SH front S5K8AAYX
def patch_clock_8974_c(s):
    anchor_freq = "\tF_MM(13000000,  gpll0,  10,  13,  60),\n"
    if "F_MM(17000000," not in s:
        assert anchor_freq in s, "ftbl_camss_gp0_1_clk 13MHz anchor not found"
        s = s.replace(
            anchor_freq,
            anchor_freq + "\tF_MM(17000000, mmpll0,   1,   1,  47),\n",
            1,
        )
    anchor_clk = '\tCLK_LOOKUP("cam_clk", camss_gp1_clk.c, "90.qcom,camera"),\n'
    if '"78.qcom,camera"' not in s:
        assert anchor_clk in s, "msm_clocks_8974_only 90.qcom,camera anchor not found"
        s = s.replace(
            anchor_clk,
            anchor_clk
            + '\tCLK_LOOKUP("cam_src_clk", mmss_gp1_clk_src.c, "78.qcom,camera"),\n'
            + '\tCLK_LOOKUP("cam_clk", camss_gp1_clk.c, "78.qcom,camera"),\n',
            1,
        )
    return s


patch_file("arch/arm/mach-msm/clock-8974.c", patch_clock_8974_c)


# 23. drivers/media/platform/msm/camera_v2/Kconfig & sensor/Makefile: wire S5K8AAYX front camera driver
def patch_camera_v2_kconfig(s):
    if "config S5K8AAYX" in s:
        return s + "\n"
    anchor = "config MT9M114\n"
    assert anchor in s, "config MT9M114 anchor not found"
    add = """config S5K8AAYX
\tbool "Sensor S5K8AAYX (YUV 1.2MP Sharp 303SH front)"
\tdepends on MSMB_CAMERA
\t---help---
\t\tSamsung S5K8AAYX 1.2MP YUV SOC front camera sensor for Sharp 303SH.

"""
    return s.replace(anchor, add + anchor, 1)


patch_file("drivers/media/platform/msm/camera_v2/Kconfig", patch_camera_v2_kconfig)


def patch_camera_sensor_makefile(s):
    if "CONFIG_S5K8AAYX" in s:
        return s + "\n"
    anchor = "obj-$(CONFIG_MT9M114) += mt9m114.o\n"
    assert anchor in s, "CONFIG_MT9M114 Makefile anchor not found"
    return s.replace(anchor, anchor + "obj-$(CONFIG_S5K8AAYX) += s5k8aayx.o\n", 1)


patch_file("drivers/media/platform/msm/camera_v2/sensor/Makefile", patch_camera_sensor_makefile)

print("ALL SURGICAL LOS18 KERNEL PATCHES APPLIED!")
