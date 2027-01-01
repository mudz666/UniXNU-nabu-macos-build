/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Minimal VFS firmware reader for Xiaomi Pad 5 (nabu) SM8150 MPSS/WCN3990.
 * Compiled as C (same as UniXNU-sheng/package/AdspFirmware.c) to avoid C++/BSD header collisions. */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/vnode.h>
#include <sys/uio.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/errno.h>
#include <IOKit/IOLib.h>
#include <stdint.h>
#include <stddef.h>

extern volatile int native_gpu_addon_stage __attribute__((weak_import));

/* Kernel-only board boot arguments (overridden by explicit unixnu.toml args).
 * Keeps unixnu.toml well under DarwinBoot's 1000-byte CommandLine limit so
 * vmm-hide= and runtime overrides fit cleanly on the command line. */
char PE_builtin_boot_args[] =
    "sched_preemption_disable_debug_mode=0 "
    "interrupt-masked-debug-mode=0 "
    "validation_disables=0x11040 "
    "offline-mobile-graphics-load=1 "
    "offline-legacy-register=1 "
    "offline-legacy-gop=1 "
    "offline-legacy-unit-scale=2 "
    "offline-legacy-pm=1 "
    "offline-legacy-validate=1 "
    "offline-legacy-transfer=1 "
    "offline-legacy-cpu-present=1 "
    "offline-legacy-phase=4 "
    "offline-key-events=1";

struct nabu_modem_fw {
    vnode_t vp;
    uint64_t size;
};

int nabu_modem_addon_ready(void)
{
    if (!&native_gpu_addon_stage) return 1;
    return __atomic_load_n(&native_gpu_addon_stage, __ATOMIC_ACQUIRE) >= 1 ? 1 : 0;
}

int nabu_modem_fw_open(const char *path, void **handle_out, uint64_t *size_out)
{
    if (!path || !handle_out || !size_out) return EINVAL;
    *handle_out = NULL;
    *size_out = 0;
    if (!nabu_modem_addon_ready()) return EAGAIN;

    vfs_context_t ctx = vfs_context_kernel();
    vnode_t vp = NULLVP;
    int error = vnode_open(path, FREAD, 0, 0, &vp, ctx);
    if (error) return error;

    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    error = vnode_getattr(vp, &va, ctx);
    if (!error && (vnode_vtype(vp) != VREG || !VATTR_IS_SUPPORTED(&va, va_data_size) || !va.va_data_size)) {
        error = EFTYPE;
    }
    if (error) {
        vnode_close(vp, FREAD, ctx);
        return error;
    }

    struct nabu_modem_fw *fw = IOMallocType(struct nabu_modem_fw);
    if (!fw) {
        vnode_close(vp, FREAD, ctx);
        return ENOMEM;
    }
    fw->vp = vp;
    fw->size = va.va_data_size;
    *handle_out = fw;
    *size_out = fw->size;
    return 0;
}

int nabu_modem_fw_read(void *handle, uint64_t offset, void *to, size_t length)
{
    struct nabu_modem_fw *fw = (struct nabu_modem_fw *)handle;
    if (!fw || !fw->vp || (!to && length)) return EINVAL;
    vfs_context_t ctx = vfs_context_kernel();
    uint8_t *out = (uint8_t *)to;
    while (length) {
        const int want = length > (1u << 28) ? (1 << 28) : (int)length;
        int resid = want;
        const int error = vn_rdwr(UIO_READ, fw->vp, (caddr_t)out, want, (off_t)offset,
                                  UIO_SYSSPACE, IO_NOAUTH, vfs_context_ucred(ctx), &resid,
                                  vfs_context_proc(ctx));
        if (error) return error;
        if (resid == want) return EIO;
        out += want - resid;
        offset += (uint64_t)(want - resid);
        length -= (size_t)(want - resid);
    }
    return 0;
}

void nabu_modem_fw_close(void *handle)
{
    struct nabu_modem_fw *fw = (struct nabu_modem_fw *)handle;
    if (!fw) return;
    if (fw->vp) {
        vnode_close(fw->vp, FREAD, vfs_context_kernel());
        fw->vp = NULLVP;
    }
    IOFreeType(fw, struct nabu_modem_fw);
}

int nabu_modem_fw_read_all(const char *path, uint32_t max_bytes, uint8_t **out_buf, uint32_t *out_len)
{
    if (!path || !out_buf || !out_len) return EINVAL;
    *out_buf = NULL;
    *out_len = 0;

    void *h = NULL;
    uint64_t sz = 0;
    int rc = nabu_modem_fw_open(path, &h, &sz);
    if (rc) return rc;
    if (!sz || sz > max_bytes) {
        nabu_modem_fw_close(h);
        return EFBIG;
    }

    uint8_t *buf = (uint8_t *)IOMallocData((vm_size_t)sz);
    if (!buf) {
        nabu_modem_fw_close(h);
        return ENOMEM;
    }
    rc = nabu_modem_fw_read(h, 0, buf, (size_t)sz);
    nabu_modem_fw_close(h);
    if (rc) {
        IOFreeData(buf, (vm_size_t)sz);
        return rc;
    }
    *out_buf = buf;
    *out_len = (uint32_t)sz;
    return 0;
}

void nabu_modem_fw_free(uint8_t *buf, uint32_t len)
{
    if (buf && len) {
        IOFreeData(buf, (vm_size_t)len);
    }
}
