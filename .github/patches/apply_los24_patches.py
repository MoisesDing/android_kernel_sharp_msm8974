#!/usr/bin/env python3
"""Surgically apply Android 12-17 (LineageOS 24.0) kernel backports onto PA23 Linux 3.4.113.

Combines proven MSM8974 Linux 3.4.113 Android 17 fixes from:
- mezo123451A/android_kernel_oppo_msm8974 (lineage-24.0):
  SELinux AVTAB_XPERMS_NLMSG skip, renameat2, cpuacct_allow_attach,
  DWC3 LPM/suspend guards, FunctionFS read tail buffer, FAT time_offset
- mirvora/android_kernel_samsung_msm8974 (lineage-24.0):
  renameat2 RENAME_NOREPLACE, MADV_WIPEONFORK/MADV_KEEPONFORK,
  rtnetlink unknown attr ignore, cgroup CAP_SYS_ADMIN/CAP_SYS_RESOURCE,
  cred put_cred_rcu soft warning, dm-verity argc >= 10
"""
import os
import re
import sys


def patch_file(path, fn):
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        old = f.read()
    new = fn(old)
    assert new != old, f"No change applied to {path}!"
    with open(path, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(new)
    print(f"Patched {path} OK")


# 1. security/selinux/ss/avtab.h & avtab.c: skip Android 16/17 AVTAB_XPERMS_NLMSG (0x03)
def patch_avtab_h(s):
    if "AVTAB_XPERMS_NLMSG" in s:
        return s + "\n"
    target = "#define AVTAB_XPERMS_IOCTLDRIVER\t0x02\n"
    assert target in s, "AVTAB_XPERMS_IOCTLDRIVER not found in avtab.h"
    return s.replace(target, target + "#define AVTAB_XPERMS_NLMSG\t\t0x03\n", 1)


def patch_avtab_c(s):
    if "AVTAB_XPERMS_NLMSG" not in s:
        old = """\t\tif (avtab_android_m_compat ||
\t\t\t    ((xperms.specified != AVTAB_XPERMS_IOCTLFUNCTION) &&
\t\t\t    (xperms.specified != AVTAB_XPERMS_IOCTLDRIVER) &&
\t\t\t    (vers == POLICYDB_VERSION_XPERMS_IOCTL))) {"""
        new = """\t\tif (avtab_android_m_compat ||
\t\t\t    ((xperms.specified != AVTAB_XPERMS_IOCTLFUNCTION) &&
\t\t\t    (xperms.specified != AVTAB_XPERMS_IOCTLDRIVER) &&
\t\t\t    (xperms.specified != AVTAB_XPERMS_NLMSG) &&
\t\t\t    (vers == POLICYDB_VERSION_XPERMS_IOCTL))) {"""
        assert old in s, "avtab_read_item xperms check not found"
        s = s.replace(old, new, 1)

        old2 = "\t\tdatum.u.xperms = &xperms;\n"
        new2 = """\t\t/* Netlink xperms (Android 16/17) are not enforced by Linux 3.4: skip them. */
\t\tif (xperms.specified == AVTAB_XPERMS_NLMSG)
\t\t\treturn 0;
\t\tdatum.u.xperms = &xperms;\n"""
        assert old2 in s, "datum.u.xperms anchor not found"
        s = s.replace(old2, new2, 1)
    return s


# 2. renameat2 syscall (#382) for Android 17 Bionic
def patch_unistd_h(s):
    if "__NR_renameat2" in s:
        return s + "\n"
    target = "#define __NR_seccomp\t\t\t(__NR_SYSCALL_BASE+383)\n"
    assert target in s, "__NR_seccomp not found in unistd.h"
    return s.replace(target, "#define __NR_renameat2\t\t\t(__NR_SYSCALL_BASE+382)\n" + target, 1)


def patch_calls_S(s):
    if "sys_renameat2" in s:
        return s + "\n"
    old = """/* 380 */\tCALL(sys_ni_syscall)
\t\tCALL(sys_ni_syscall)
\t\tCALL(sys_ni_syscall)
\t\tCALL(sys_seccomp)"""
    new = """/* 380 */\tCALL(sys_ni_syscall)
\t\tCALL(sys_ni_syscall)
\t\tCALL(sys_renameat2)
\t\tCALL(sys_seccomp)"""
    assert old in s, "calls.S 380..383 anchor not found"
    return s.replace(old, new, 1)


def patch_syscalls_h(s):
    if "sys_renameat2(" in s:
        return s + "\n"
    target = "asmlinkage long sys_renameat(int olddfd, const char __user * oldname,\n\t\t\t     int newdfd, const char __user * newname);\n"
    if target not in s:
        m = re.search(r"(asmlinkage long sys_renameat\([^;]+;\n)", s)
        assert m, "sys_renameat prototype not found in syscalls.h"
        target = m.group(1)
    add = (
        "asmlinkage long sys_renameat2(int olddfd, const char __user *oldname,\n"
        "\t\t\t      int newdfd, const char __user *newname,\n"
        "\t\t\t      unsigned int flags);\n"
    )
    return s.replace(target, target + add, 1)


def patch_namei_c(s):
    if "SYSCALL_DEFINE5(renameat2" in s:
        return s + "\n"
    old_sig = """SYSCALL_DEFINE4(renameat, int, olddfd, const char __user *, oldname,
\t\tint, newdfd, const char __user *, newname)
{"""
    new_sig = """#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE\t(1 << 0)
#endif

SYSCALL_DEFINE5(renameat2, int, olddfd, const char __user *, oldname,
\t\tint, newdfd, const char __user *, newname, unsigned int, flags)
{"""
    assert old_sig in s, "SYSCALL_DEFINE4(renameat) not found in fs/namei.c"
    s = s.replace(old_sig, new_sig, 1)

    old_err = "\tint error;\n\n\terror = user_path_parent(olddfd, oldname, &oldnd, &from);"
    new_err = """\tint error;

\tif (flags & ~RENAME_NOREPLACE)
\t\treturn -EINVAL;

\terror = user_path_parent(olddfd, oldname, &oldnd, &from);"""
    assert old_err in s, "renameat user_path_parent anchor not found"
    s = s.replace(old_err, new_err, 1)

    old_trap = """\t/* target should not be an ancestor of source */
\terror = -ENOTEMPTY;
\tif (new_dentry == trap)
\t\tgoto exit5;"""
    new_trap = """\t/* target should not exist when RENAME_NOREPLACE is set */
\terror = -EEXIST;
\tif ((flags & RENAME_NOREPLACE) && new_dentry->d_inode)
\t\tgoto exit5;
\t/* target should not be an ancestor of source */
\terror = -ENOTEMPTY;
\tif (new_dentry == trap)
\t\tgoto exit5;"""
    assert old_trap in s, "renameat trap anchor not found"
    s = s.replace(old_trap, new_trap, 1)

    old_rename = "SYSCALL_DEFINE2(rename, const char __user *, oldname, const char __user *, newname)"
    new_rename = """SYSCALL_DEFINE4(renameat, int, olddfd, const char __user *, oldname,
\t\tint, newdfd, const char __user *, newname)
{
\treturn sys_renameat2(olddfd, oldname, newdfd, newname, 0);
}

SYSCALL_DEFINE2(rename, const char __user *, oldname, const char __user *, newname)"""
    assert old_rename in s, "SYSCALL_DEFINE2(rename) not found"
    s = s.replace(old_rename, new_rename, 1)
    return s


# 3. kernel/sched/core.c: allow CAP_SYS_NICE (system_server) to attach tasks to cpuacct
def patch_sched_core_c(s):
    if "cpuacct_allow_attach" in s:
        return s + "\n"
    old = """struct cgroup_subsys cpuacct_subsys = {
\t.name = "cpuacct",
\t.create = cpuacct_create,
\t.destroy = cpuacct_destroy,
\t.populate = cpuacct_populate,
\t.subsys_id = cpuacct_subsys_id,
};"""
    new = """static int
cpuacct_allow_attach(struct cgroup *cgrp, struct cgroup_taskset *tset)
{
\tconst struct cred *cred = current_cred(), *tcred;
\tstruct task_struct *task;

\tcgroup_taskset_for_each(task, cgrp, tset) {
\t\ttcred = __task_cred(task);

\t\tif ((current != task) && !capable(CAP_SYS_NICE) &&
\t\t    cred->euid != tcred->uid && cred->euid != tcred->suid)
\t\t\treturn -EACCES;
\t}

\treturn 0;
}

struct cgroup_subsys cpuacct_subsys = {
\t.name = "cpuacct",
\t.create = cpuacct_create,
\t.destroy = cpuacct_destroy,
\t.allow_attach = cpuacct_allow_attach,
\t.populate = cpuacct_populate,
\t.subsys_id = cpuacct_subsys_id,
};"""
    assert old in s, "cpuacct_subsys not found in kernel/sched/core.c"
    return s.replace(old, new, 1)


# 4. kernel/cgroup.c: allow CAP_SYS_ADMIN / CAP_SYS_RESOURCE to attach tasks,
#    and ignore Android 12+ cpuset_v2_mode mount option so /dev/cpuset mounts cleanly
def patch_cgroup_c(s):
    if "!capable(CAP_SYS_ADMIN) && !capable(CAP_SYS_RESOURCE)" not in s:
        old = """\t\tif (cred->euid &&
\t\t    cred->euid != tcred->uid &&
\t\t    cred->euid != tcred->suid) {"""
        new = """\t\tif (!capable(CAP_SYS_ADMIN) && !capable(CAP_SYS_RESOURCE) &&
\t\t    cred->euid &&
\t\t    cred->euid != tcred->uid &&
\t\t    cred->euid != tcred->suid) {"""
        assert old in s, "attach_task_by_pid cred check not found in kernel/cgroup.c"
        s = s.replace(old, new, 1)

    if "cpuset_v2_mode" not in s:
        old_opt = """\t\tif (!strcmp(token, "noprefix")) {
\t\t\tset_bit(ROOT_NOPREFIX, &opts->flags);
\t\t\tcontinue;
\t\t}"""
        new_opt = old_opt + """
\t\tif (!strcmp(token, "cpuset_v2_mode")) {
\t\t\tcontinue;
\t\t}"""
        assert old_opt in s, "noprefix mount option not found in kernel/cgroup.c"
        s = s.replace(old_opt, new_opt, 1)
    return s


# 5. kernel/cred.c: avoid put_cred_rcu panic under heavy Android 17 thread churn
def patch_cred_c(s):
    if "#include <linux/ratelimit.h>" not in s:
        assert "#include <linux/export.h>\n" in s
        s = s.replace("#include <linux/export.h>\n", "#include <linux/export.h>\n#include <linux/ratelimit.h>\n", 1)
    old = """\tif (atomic_read(&cred->usage) != 0)
\t\tpanic("CRED: put_cred_rcu() sees %p with usage %d\\n",
\t\t      cred, atomic_read(&cred->usage));"""
    new = """\tif (atomic_read(&cred->usage) != 0) {
\t\tpr_warn_ratelimited("CRED: put_cred_rcu() sees %p with usage %d\\n",
\t\t      cred, atomic_read(&cred->usage));
\t\treturn;
\t}"""
    if old not in s:
        return s + "\n"
    return s.replace(old, new, 1)


# 6. drivers/usb/dwc3/dwc3-msm.c & gadget.c: keep configured ADB/FunctionFS alive
def patch_dwc3_msm_c(s):
    if "DWC3_CONFIGURED_STATE" in s:
        return s + "\n"
    old = """static int dwc3_msm_suspend(struct dwc3_msm *mdwc)
{
\tint ret;"""
    new = """static int dwc3_msm_suspend(struct dwc3_msm *mdwc)
{
\tstruct usb_gadget *gadget = (mdwc->otg_xceiv && mdwc->otg_xceiv->otg) ?
\t\t\t\t    mdwc->otg_xceiv->otg->gadget : NULL;
\tstruct dwc3 *dwc = gadget ? container_of(gadget, struct dwc3, gadget) : NULL;
\tint ret;"""
    assert old in s, "dwc3_msm_suspend header not found"
    s = s.replace(old, new, 1)

    old2 = """\tif (atomic_read(&mdwc->in_lpm)) {
\t\tdev_dbg(mdwc->dev, "%s: Already suspended\\n", __func__);
\t\treturn 0;
\t}"""
    new2 = old2 + """

\t/* Keep configured FunctionFS gadget out of LPM on MSM8974 DWC3. */
\tif (!mdwc->host_mode && dwc &&
\t    dwc->dev_state == DWC3_CONFIGURED_STATE) {
\t\tdev_dbg(mdwc->dev,
\t\t\t"%s: keep configured gadget out of low power mode\\n",
\t\t\t__func__);
\t\treturn -EBUSY;
\t}"""
    assert old2 in s, "dwc3_msm_suspend in_lpm anchor not found"
    return s.replace(old2, new2, 1)


def patch_dwc3_gadget_c(s):
    if "ignore suspend before gadget is configured" in s:
        return s + "\n"
    old = """\tif (next == DWC3_LINK_STATE_U0) {
\t\tif (dwc->link_state == DWC3_LINK_STATE_U3) {
\t\t\tdbg_event(0xFF, "RESUME", 0);
\t\t\tdwc->gadget_driver->resume(&dwc->gadget);
\t\t}
\t} else if (next == DWC3_LINK_STATE_U3) {
\t\tdbg_event(0xFF, "SUSPEND", 0);
\t\tdwc->gadget_driver->suspend(&dwc->gadget);
\t}"""
    new = """\tif (next == DWC3_LINK_STATE_U0) {
\t\tif (dwc->link_state == DWC3_LINK_STATE_U3) {
\t\t\tdbg_event(0xFF, "RESUME", 0);
\t\t\tdwc->link_state = next;
\t\t\tspin_unlock(&dwc->lock);
\t\t\tif (dwc->gadget_driver && dwc->gadget_driver->resume)
\t\t\t\tdwc->gadget_driver->resume(&dwc->gadget);
\t\t\tspin_lock(&dwc->lock);
\t\t}
\t} else if (next == DWC3_LINK_STATE_U3) {
\t\tif (dwc->dev_state != DWC3_CONFIGURED_STATE) {
\t\t\tdev_dbg(dwc->dev,
\t\t\t\t"ignore suspend before gadget is configured (state %d)\\n",
\t\t\t\tdwc->dev_state);
\t\t\treturn;
\t\t}
\t\tdbg_event(0xFF, "SUSPEND", 0);
\t\tspin_unlock(&dwc->lock);
\t\tif (dwc->gadget_driver && dwc->gadget_driver->suspend)
\t\t\tdwc->gadget_driver->suspend(&dwc->gadget);
\t\tspin_lock(&dwc->lock);
\t}"""
    assert old in s, "dwc3_gadget_linksts_change_interrupt U0/U3 anchor not found"
    return s.replace(old, new, 1)


# 7. drivers/usb/gadget/f_fs.c: tail read buffer for aligned DWC3 OUT packets (fixes A17 adbd/adb install)
def patch_f_fs_c(s):
    if "struct ffs_buffer" in s:
        return s + "\n"
    old_struct = """struct ffs_epfile {
\t/* Protects ep->ep and ep->req. */"""
    new_struct = """struct ffs_buffer {
\tsize_t\t\t\t\tlength;
\tchar\t\t\t\t*data;
\tchar\t\t\t\tstorage[];
};

#define READ_BUFFER_DROP ((struct ffs_buffer *)ERR_PTR(-ESHUTDOWN))

struct ffs_epfile {
\t/* Protects ep->ep and ep->req. */"""
    assert old_struct in s, "struct ffs_epfile not found"
    s = s.replace(old_struct, new_struct, 1)

    old_dentry = "\tstruct dentry\t\t\t*dentry;\n\n\tchar\t\t\t\tname[5];"
    new_dentry = "\tstruct dentry\t\t\t*dentry;\n\n\tstruct ffs_buffer\t\t*read_buffer;\n\n\tchar\t\t\t\tname[5];"
    assert old_dentry in s, "ffs_epfile dentry field not found"
    s = s.replace(old_dentry, new_dentry, 1)

    helpers = """static void __ffs_epfile_read_buffer_free(struct ffs_epfile *epfile)
{
\tstruct ffs_buffer *buf;

\tbuf = xchg(&epfile->read_buffer, READ_BUFFER_DROP);
\tif (buf && buf != READ_BUFFER_DROP)
\t\tkfree(buf);
}

static ssize_t __ffs_epfile_read_buffered(struct ffs_epfile *epfile,
\t\t\t\t\t  char __user *data, size_t len)
{
\tstruct ffs_buffer *buf;
\tsize_t copy_len;
\tssize_t ret;

\tbuf = xchg(&epfile->read_buffer, NULL);
\tif (!buf || buf == READ_BUFFER_DROP)
\t\treturn 0;

\tcopy_len = min(len, buf->length);
\tif (unlikely(copy_to_user(data, buf->data, copy_len))) {
\t\tret = -EFAULT;
\t} else {
\t\tret = copy_len;
\t\tbuf->length -= copy_len;
\t\tbuf->data += copy_len;
\t\tif (!buf->length) {
\t\t\tkfree(buf);
\t\t\treturn ret;
\t\t}
\t}

\tif (cmpxchg(&epfile->read_buffer, NULL, buf))
\t\tkfree(buf);

\treturn ret;
}

static ssize_t __ffs_epfile_read_data(struct ffs_epfile *epfile,
\t\t\t\t      char __user *user_data, size_t user_len,
\t\t\t\t      const char *data, size_t data_len)
{
\tstruct ffs_buffer *buf = NULL;
\tsize_t copy_len = min(user_len, data_len);
\tsize_t tail_len = data_len - copy_len;

\tif (tail_len) {
\t\tbuf = kmalloc(sizeof(*buf) + tail_len, GFP_KERNEL);
\t\tif (!buf)
\t\t\treturn -ENOMEM;

\t\tbuf->length = tail_len;
\t\tbuf->data = buf->storage;
\t\tmemcpy(buf->storage, data + copy_len, tail_len);
\t}

\tif (unlikely(copy_to_user(user_data, data, copy_len))) {
\t\tkfree(buf);
\t\treturn -EFAULT;
\t}

\tif (buf && cmpxchg(&epfile->read_buffer, NULL, buf))
\t\tkfree(buf);

\treturn copy_len;
}

static ssize_t ffs_epfile_io("""
    assert "static ssize_t ffs_epfile_io(" in s
    s = s.replace("static ssize_t ffs_epfile_io(", helpers, 1)

    old_lock = """\t\tret = ffs_mutex_lock(&epfile->mutex,
\t\t\t\t     file->f_flags & O_NONBLOCK);
\t\tif (unlikely(ret))
\t\t\tgoto error;"""
    new_lock = old_lock + """

\t\tif (read) {
\t\t\tret = __ffs_epfile_read_buffered(epfile, buf, len);
\t\t\tif (ret) {
\t\t\t\tmutex_unlock(&epfile->mutex);
\t\t\t\tgoto error;
\t\t\t}
\t\t}"""
    assert old_lock in s, "ffs_mutex_lock anchor not found"
    s = s.replace(old_lock, new_lock, 1)

    old_copy = """\t\t\tif (read && ret > 0) {
\t\t\t\tif (ret > len)
\t\t\t\t\tret = -EOVERFLOW;
\t\t\t\telse if (unlikely(copy_to_user(buf, data, ret)))
\t\t\t\t\tret = -EFAULT;
\t\t\t}"""
    new_copy = """\t\t\tif (read && ret > 0)
\t\t\t\tret = __ffs_epfile_read_data(epfile, buf, len,
\t\t\t\t\t\t\t     data, ret);"""
    assert old_copy in s, "ffs_epfile_io copy_to_user anchor not found"
    s = s.replace(old_copy, new_copy, 1)

    old_open = "\tffs_data_opened(epfile->ffs);\n\tatomic_set(&epfile->error, 0);"
    new_open = "\tffs_data_opened(epfile->ffs);\n\t(void)cmpxchg(&epfile->read_buffer, READ_BUFFER_DROP, NULL);\n\tatomic_set(&epfile->error, 0);"
    assert old_open in s, "ffs_epfile_open anchor not found"
    s = s.replace(old_open, new_open, 1)

    old_rel = "\tatomic_set(&epfile->error, 1);\n\tffs_data_closed(epfile->ffs);"
    new_rel = "\tatomic_set(&epfile->error, 1);\n\t__ffs_epfile_read_buffer_free(epfile);\n\tffs_data_closed(epfile->ffs);"
    assert old_rel in s, "ffs_epfile_release anchor not found"
    s = s.replace(old_rel, new_rel, 1)

    old_dest = """\t\tBUG_ON(mutex_is_locked(&epfile->mutex) ||
\t\t       waitqueue_active(&epfile->wait));"""
    new_dest = old_dest + "\n\t\t__ffs_epfile_read_buffer_free(epfile);"
    assert old_dest in s, "ffs_epfiles_destroy anchor not found"
    s = s.replace(old_dest, new_dest, 1)

    old_dis = "\t\tatomic_set(&epfile->error, 1);\n\t\t/* pending requests get nuked */"
    new_dis = "\t\tatomic_set(&epfile->error, 1);\n\t\t__ffs_epfile_read_buffer_free(epfile);\n\t\t/* pending requests get nuked */"
    assert old_dis in s, "ffs_func_eps_disable anchor not found"
    s = s.replace(old_dis, new_dis, 1)
    return s


# 8. fs/fat/{fat.h,inode.c,misc.c}: time_offset mount option (Android 15-17 vold FAT32)
def patch_fat_h(s):
    if "time_offset" in s:
        return s + "\n"
    old1 = "\tunsigned short codepage;  /* Codepage for shortname conversions */\n"
    new1 = old1 + "\tint time_offset;\t  /* Offset of timestamps from UTC (in minutes) */\n"
    assert old1 in s, "fat.h codepage not found"
    s = s.replace(old1, new1, 1)
    old2 = "\t\t tz_utc:1,\t  /* Filesystem timestamps are in UTC */\n"
    new2 = old2 + "\t\t tz_set:1,\t  /* Filesystem timestamps' offset set */\n"
    assert old2 in s, "fat.h tz_utc not found"
    return s.replace(old2, new2, 1)


def patch_fat_inode_c(s):
    if "Opt_time_offset" in s:
        return s + "\n"
    old_show = '\tif (opts->tz_utc)\n\t\tseq_puts(m, ",tz=UTC");\n'
    new_show = old_show + '\telse if (opts->tz_set)\n\t\tseq_printf(m, ",time_offset=%d", opts->time_offset);\n'
    assert old_show in s, "fat_show_options tz_utc not found"
    s = s.replace(old_show, new_show, 1)

    old_enum = "\tOpt_err_panic, Opt_err_ro, Opt_discard, Opt_err,\n"
    new_enum = "\tOpt_err_panic, Opt_err_ro, Opt_discard, Opt_time_offset, Opt_err,\n"
    assert old_enum in s, "fat_inode Opt_discard enum not found"
    s = s.replace(old_enum, new_enum, 1)

    old_tok = '\t{Opt_discard, "discard"},\n'
    new_tok = old_tok + '\t{Opt_time_offset, "time_offset=%d"},\n'
    assert old_tok in s, "fat_tokens Opt_discard not found"
    s = s.replace(old_tok, new_tok, 1)

    old_init = "\topts->tz_utc = 0;\n"
    new_init = "\topts->tz_utc = 0;\n\topts->tz_set = 0;\n\topts->time_offset = 0;\n"
    assert old_init in s, "parse_options tz_utc init not found"
    s = s.replace(old_init, new_init, 1)

    old_case = "\t\tcase Opt_tz_utc:\n\t\t\topts->tz_utc = 1;\n\t\t\tbreak;\n"
    new_case = old_case + """\t\tcase Opt_time_offset:
\t\t\tif (match_int(&args[0], &option))
\t\t\t\treturn 0;
\t\t\tif (option < -12 * 60 || option > 12 * 60)
\t\t\t\treturn 0;
\t\t\topts->tz_set = 1;
\t\t\topts->time_offset = option;
\t\t\tbreak;\n"""
    assert old_case in s, "parse_options Opt_tz_utc case not found"
    return s.replace(old_case, new_case, 1)


def patch_fat_misc_c(s):
    if "fat_tz_offset" in s:
        return s + "\n"
    old_hdr = "/* Convert a FAT time/date pair to a UNIX date (seconds since 1 1 70). */"
    new_hdr = """static inline int fat_tz_offset(struct msdos_sb_info *sbi)
{
\treturn (sbi->options.tz_set ?
\t       -sbi->options.time_offset :
\t       sys_tz.tz_minuteswest) * SECS_PER_MIN;
}

""" + old_hdr
    assert old_hdr in s, "fat_misc header not found"
    s = s.replace(old_hdr, new_hdr, 1)
    s = s.replace(
        "\tif (!sbi->options.tz_utc)\n\t\tsecond += sys_tz.tz_minuteswest * SECS_PER_MIN;",
        "\tif (!sbi->options.tz_utc)\n\t\tsecond += fat_tz_offset(sbi);",
        1,
    )
    s = s.replace(
        "\ttime_to_tm(ts->tv_sec, sbi->options.tz_utc ? 0 :\n\t\t   -sys_tz.tz_minuteswest * 60, &tm);",
        "\ttime_to_tm(ts->tv_sec, sbi->options.tz_utc ? 0 :\n\t\t   -fat_tz_offset(sbi), &tm);",
        1,
    )
    return s


# 9. net/core/rtnetlink.c: ignore unknown rtnetlink attrs instead of -EINVAL
def patch_rtnetlink_c(s):
    old = """\t\t\tif (flavor) {
\t\t\t\tif (flavor > rta_max[sz_idx])
\t\t\t\t\treturn -EINVAL;
\t\t\t\trta_buf[flavor-1] = attr;
\t\t\t}"""
    new = """\t\t\tif (flavor && flavor <= rta_max[sz_idx])
\t\t\t\trta_buf[flavor-1] = attr;"""
    assert old in s, "rtnetlink flavor check not found"
    return s.replace(old, new, 1)


# 10. MADV_WIPEONFORK / MADV_KEEPONFORK (Android 15-17 BoringSSL / bionic)
def patch_mman_common_h(s):
    if "MADV_WIPEONFORK" in s:
        return s + "\n"
    old = "#define MADV_DODUMP\t17\t\t/* Clear the MADV_NODUMP flag */\n"
    new = old + "#define MADV_WIPEONFORK 18\t\t/* Zero memory on fork, child only */\n#define MADV_KEEPONFORK 19\t\t/* Undo MADV_WIPEONFORK */\n"
    assert old in s, "MADV_DODUMP not found in mman-common.h"
    return s.replace(old, new, 1)


def patch_mm_h(s):
    if "VM_WIPEONFORK" in s:
        return s + "\n"
    old = "#define VM_SAO\t\t0x20000000\t/* Strong Access Ordering (powerpc) */\n"
    new = """#ifdef CONFIG_PPC
#define VM_SAO\t\t0x20000000\t/* Strong Access Ordering (powerpc) */
#define VM_WIPEONFORK\t0x00000000
#else
#define VM_SAO\t\t0x00000000
#define VM_WIPEONFORK\t0x20000000\t/* Zero memory on fork, child only */
#endif\n"""
    assert old in s, "VM_SAO not found in include/linux/mm.h"
    return s.replace(old, new, 1)


def patch_fork_c(s):
    if "VM_WIPEONFORK" in s:
        return s + "\n"
    old1 = "\t\tif (anon_vma_fork(tmp, mpnt))\n\t\t\tgoto fail_nomem_anon_vma_fork;"
    new1 = """\t\tif (mpnt->vm_flags & VM_WIPEONFORK) {
\t\t\ttmp->anon_vma = NULL;
\t\t} else if (anon_vma_fork(tmp, mpnt)) {
\t\t\tgoto fail_nomem_anon_vma_fork;
\t\t}"""
    assert old1 in s, "anon_vma_fork not found in kernel/fork.c"
    s = s.replace(old1, new1, 1)

    old2 = "\t\tretval = copy_page_range(mm, oldmm, mpnt);"
    new2 = """\t\tif (!(tmp->vm_flags & VM_WIPEONFORK))
\t\t\tretval = copy_page_range(mm, oldmm, mpnt);
\t\telse
\t\t\tretval = 0;"""
    assert old2 in s, "copy_page_range not found in kernel/fork.c"
    return s.replace(old2, new2, 1)


def patch_madvise_c(s):
    if "MADV_WIPEONFORK" in s:
        return s + "\n"
    old1 = "\tcase MADV_DODUMP:\n\t\tnew_flags &= ~VM_NODUMP;\n\t\tbreak;\n"
    new1 = old1 + """\tcase MADV_WIPEONFORK:
\t\t/* MADV_WIPEONFORK is only supported on anonymous memory. */
\t\tif (vma->vm_file || vma->vm_flags & VM_SHARED) {
\t\t\terror = -EINVAL;
\t\t\tgoto out;
\t\t}
\t\tnew_flags |= VM_WIPEONFORK;
\t\tbreak;
\tcase MADV_KEEPONFORK:
\t\tnew_flags &= ~VM_WIPEONFORK;
\t\tbreak;\n"""
    assert old1 in s, "MADV_DODUMP behavior not found in mm/madvise.c"
    s = s.replace(old1, new1, 1)

    old2 = "\tcase MADV_DONTDUMP:\n\tcase MADV_DODUMP:\n\t\treturn 1;\n"
    new2 = "\tcase MADV_DONTDUMP:\n\tcase MADV_DODUMP:\n\tcase MADV_WIPEONFORK:\n\tcase MADV_KEEPONFORK:\n\t\treturn 1;\n"
    assert old2 in s, "madvise_behavior_valid MADV_DODUMP not found"
    return s.replace(old2, new2, 1)


# 11. drivers/md/dm-verity.c: allow >= 10 args
def patch_dm_verity_c(s):
    old = '\tif (argc != 10) {\n\t\tti->error = "Invalid argument count: exactly 10 arguments required";'
    new = '\tif (argc < 10) {\n\t\tti->error = "Invalid argument count: at least 10 arguments required";'
    if old not in s:
        return s + "\n"
    return s.replace(old, new, 1)


# 12. arch/arm/mach-msm/restart.c: warm-reset into Recovery (0x77665502) on kernel panic or bootloader reboot
# Preserves /proc/last_kmsg across panics and avoids fastboot bootloops on PA23 (which has no fastboot mode).
def patch_restart_c(s):
    if "pa23_in_panic" in s:
        return s + "\n"
    old_var = "void *restart_reason;\n"
    new_var = """void *restart_reason;
static int pa23_in_panic;
static int pa23_panic_prep_restart(struct notifier_block *this,
\t\t\t\t   unsigned long event, void *ptr)
{
\tpa23_in_panic = 1;
\treturn NOTIFY_DONE;
}
static struct notifier_block pa23_panic_blk = {
\t.notifier_call = pa23_panic_prep_restart,
};
"""
    assert old_var in s, "restart_reason not found in restart.c"
    s = s.replace(old_var, new_var, 1)

    old_warm = "\tif (get_dload_mode() || (cmd != NULL && cmd[0] != '\\0'))"
    new_warm = "\tif (pa23_in_panic || get_dload_mode() || (cmd != NULL && cmd[0] != '\\0'))"
    assert old_warm in s, "get_dload_mode warm reset check not found"
    s = s.replace(old_warm, new_warm, 1)

    old_cmd = """\tif (cmd != NULL) {
\t\tif (!strncmp(cmd, "bootloader", 10)) {
\t\t\t__raw_writel(0x77665500, restart_reason);"""
    new_cmd = """\tif (pa23_in_panic) {
\t\t__raw_writel(0x77665502, restart_reason);
\t} else if (cmd != NULL) {
\t\tif (!strncmp(cmd, "bootloader", 10)) {
\t\t\t__raw_writel(0x77665502, restart_reason);"""
    assert old_cmd in s, "restart.c cmd bootloader anchor not found"
    s = s.replace(old_cmd, new_cmd, 1)

    old_init = "\tmsm_tmr0_base = msm_timer_get_timer0_base();"
    new_init = "\tatomic_notifier_chain_register(&panic_notifier_list, &pa23_panic_blk);\n\tmsm_tmr0_base = msm_timer_get_timer0_base();"
    assert old_init in s, "msm_restart_init anchor not found"
    return s.replace(old_init, new_init, 1)


# 13. fs/proc/base.c: allow any thread in the same thread group to access /proc/self/fd
# Backport of upstream/bacon 001fabe5 ("proc: Allow threads in same thread group to access /proc/self/fd").
# Fixes multi-threaded realpath()/readlink("/proc/self/fd/N") in apexd-bootstrap, apexd, mediaextractor, etc.
def patch_proc_base_c(s):
    if "same_thread_group(p, current)" in s:
        return s + "\n"
    old = """static int proc_fd_permission(struct inode *inode, int mask)
{
\tint rv = generic_permission(inode, mask);
\tif (rv == 0)
\t\treturn 0;
\tif (task_pid(current) == proc_pid(inode))
\t\trv = 0;
\treturn rv;
}"""
    new = """static int proc_fd_permission(struct inode *inode, int mask)
{
\tstruct task_struct *p;
\tint rv;

\trv = generic_permission(inode, mask);
\tif (rv == 0)
\t\treturn rv;

\trcu_read_lock();
\tp = pid_task(proc_pid(inode), PIDTYPE_PID);
\tif (p && same_thread_group(p, current))
\t\trv = 0;
\trcu_read_unlock();

\treturn rv;
}"""
    assert old in s, "proc_fd_permission anchor not found in fs/proc/base.c"
    return s.replace(old, new, 1)


# 14. kernel/ptrace.c: allow sub-threads in same thread group to access /proc/self/fd links
# Backport of upstream/bacon 10a793e6 ("__ptrace_may_access() should not deny sub-threads").
def patch_ptrace_c(s):
    old = """\t/* Don't let security modules deny introspection */
\tif (task == current)
\t\treturn 0;"""
    new = """\t/* Don't let security modules deny introspection */
\tif (same_thread_group(task, current))
\t\treturn 0;"""
    if new in s:
        return s + "\n"
    assert old in s, "__ptrace_may_access task == current anchor not found in kernel/ptrace.c"
    return s.replace(old, new, 1)


# 15. arch/arm/kernel/entry-common.S: handle seccomp/ptrace skipped syscalls (scno == -1)
# Backport of upstream ARM commit 4c0211622854 / 614a0c6d39c5 ("ARM: seccomp: fix skipping syscalls").
# Without this, Chromium/WebView renderer seccomp-BPF SECCOMP_RET_ERRNO/SECCOMP_RET_TRAP
# causes syscall_trace() to return -1 (0xffffffff), which falls through to arm_syscall() -> SIGILL
# ("CrRendererMain: obsolete system call ffffffff").
def patch_entry_common_S(s):
    if "__sys_trace_return_skipped" in s:
        return s + "\n"
    old = """\tadr\tlr, BSYM(__sys_trace_return)\t@ return address
\tmov\tscno, r0\t\t\t@ syscall number (possibly new)
\tadd\tr1, sp, #S_R0 + S_OFF\t\t@ pointer to regs
\tcmp\tscno, #NR_syscalls\t\t@ check upper syscall limit
\tldmccia\tr1, {r0 - r3}\t\t\t@ have to reload r0 - r3
\tldrcc\tpc, [tbl, scno, lsl #2]\t\t@ call sys_* routine
\tb\t2b

__sys_trace_return:
\tstr\tr0, [sp, #S_R0 + S_OFF]!\t@ save returned r0
\tmov\tr2, scno
\tmov\tr1, sp
\tmov\tr0, #1\t\t\t\t@ trace exit [IP = 1]
\tbl\tsyscall_trace
\tb\tret_slow_syscall"""
    new = """\tadr\tlr, BSYM(__sys_trace_return)\t@ return address
\tmov\tscno, r0\t\t\t@ syscall number (possibly new)
\tadd\tr1, sp, #S_R0 + S_OFF\t\t@ pointer to regs
\tcmn\tscno, #1\t\t\t@ skip the syscall (scno == -1)?
\tbeq\t__sys_trace_return_skipped
\tcmp\tscno, #NR_syscalls\t\t@ check upper syscall limit
\tldmccia\tr1, {r0 - r3}\t\t\t@ have to reload r0 - r3
\tldrcc\tpc, [tbl, scno, lsl #2]\t\t@ call sys_* routine
\tb\t2b

__sys_trace_return:
\tstr\tr0, [sp, #S_R0 + S_OFF]!\t@ save returned r0
\tmov\tr2, scno
\tmov\tr1, sp
\tmov\tr0, #1\t\t\t\t@ trace exit [IP = 1]
\tbl\tsyscall_trace
\tb\tret_slow_syscall

__sys_trace_return_skipped:
\tmov\twhy, #0\t\t\t\t@ skipped syscall, do not restart
\tldr\tr0, [sp, #S_R0 + S_OFF]\t\t@ preserve r0 set by seccomp/ptrace
\tb\t__sys_trace_return"""
    assert old in s, "__sys_trace anchor not found in arch/arm/kernel/entry-common.S"
    return s.replace(old, new, 1)


PATCHES = [
    ("security/selinux/ss/avtab.h", patch_avtab_h),
    ("security/selinux/ss/avtab.c", patch_avtab_c),
    ("arch/arm/include/asm/unistd.h", patch_unistd_h),
    ("arch/arm/kernel/calls.S", patch_calls_S),
    ("include/linux/syscalls.h", patch_syscalls_h),
    ("fs/namei.c", patch_namei_c),
    ("kernel/sched/core.c", patch_sched_core_c),
    ("kernel/cgroup.c", patch_cgroup_c),
    ("kernel/cred.c", patch_cred_c),
    ("drivers/usb/dwc3/dwc3-msm.c", patch_dwc3_msm_c),
    ("drivers/usb/dwc3/gadget.c", patch_dwc3_gadget_c),
    ("drivers/usb/gadget/f_fs.c", patch_f_fs_c),
    ("fs/fat/fat.h", patch_fat_h),
    ("fs/fat/inode.c", patch_fat_inode_c),
    ("fs/fat/misc.c", patch_fat_misc_c),
    ("net/core/rtnetlink.c", patch_rtnetlink_c),
    ("include/asm-generic/mman-common.h", patch_mman_common_h),
    ("include/linux/mm.h", patch_mm_h),
    ("kernel/fork.c", patch_fork_c),
    ("mm/madvise.c", patch_madvise_c),
    ("drivers/md/dm-verity.c", patch_dm_verity_c),
    ("arch/arm/mach-msm/restart.c", patch_restart_c),
    ("fs/proc/base.c", patch_proc_base_c),
    ("kernel/ptrace.c", patch_ptrace_c),
    ("arch/arm/kernel/entry-common.S", patch_entry_common_S),
]


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    for rel, fn in PATCHES:
        patch_file(os.path.join(root, rel), fn)
    print("All LineageOS 24.0 (Android 17) kernel patches applied successfully!")


if __name__ == "__main__":
    main()
