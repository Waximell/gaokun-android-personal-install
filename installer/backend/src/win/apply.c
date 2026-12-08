/* Windows：装 Android 到一段空闲空间（双系统），对应 LiveCD 的 gk3l apply --mode alongside，但 ESP 不共用：
 * Android 用自己那块（方案里的 esp，300 MiB，FAT32），Windows 的 ESP 与启动链一个字节都不动。
 *
 *   gk3w apply --disk N --region-start LBA --region-end LBA --release DIR --sdboot FILE --backup-dir DIR
 *              [--mke2fs PATH] [--machine-id HEX32] [--default-os android|windows] [--userdata-mib N] [--real-disk]
 *
 * 发布目录：boot.img、super.img.zst，可选 install-artifacts.sha256（有就逐个核对）。
 * 步骤与进度代码同 gk3l apply：1 check / verify-sha / test-zst → 2 plan → 5 write-gpt → 15 format → 30 write-super
 * → 70 write-boot → 80 bootloader → 100 done。★ 所有输入在第一次写盘之前验完（boot.img 拆得开、super 完整试解一遍、
 * ESP 放得下、区间确实空闲、分区名不重），之后 ERR 一律带 touched=yes。
 *
 * metadata / userdata 的格式化：给了 --mke2fs（本仓 mke2fs/build.sh 编的 mke2fs.exe，同目录要有 mke2fs.conf）时，
 * 照 fastboot -w 的做法：动盘之前用 mke2fs -E android_sparse 按分区大小各生成一个 sparse 镜像并完整试解，格式化那一步
 * 用与 super 同一套 sparse 写入写进去，写完核对 ext4 魔数与卷标。参数同 LiveCD（gk3l：-L 卷标、userdata
 * 加 -m 0），配置是 Debian 13 的同一份 mke2fs.conf，所以特性、块大小（metadata 1 KiB）与 LiveCD 相同
 * （mke2fs/test-align.sh 对拍）。4Kn 盘上加 -b 4096（LiveCD 的 mkfs.ext4 在 4Kn 块设备上也会把块大小提到扇区大小），
 * 否则 metadata 的 1 KiB 块写不了无缓冲 I/O。lazy_itable_init=1 与 LiveCD 相同：sparse 输出里 mke2fs 的“清零”
 * 等于不写（DONT_CARE），inode 表所在的块留着缩分区之前的旧数据，所以块组必须如实标成“没清零”，由内核首次挂载后
 * 在后台清零（lazy_itable_init=0 会把块组标成已清零，那就是谎报）。没给 --mke2fs 时退回清零（metadata 整个、
 * userdata 开头 16 MiB），由 fstab 的 formattable 在首次开机格式化（尚未上机验证）。
 *
 * ESP：新分区整块用 fatw.c 一次写出完整的 FAT32（引导扇区、两份 FAT、根目录、数据簇，不读分区里原有的内容），
 * 再写 systemd-boot、两个槽的 Image/dtb/ramdisk 与两条 BLS 条目；每个块写完立即读回比对。动盘之前先按这些文件算一次
 * gk3w_fat_size_for，300 MiB 放不下就不动盘。启动项不写 NVRAM：固件扫盘时会自己列出 \EFI\BOOT\BOOTAA64.EFI
 * （2026-12 在一台已经装着 Linux 的第二块 ESP 上确认过）。
 *
 * 默认只对 VHD 虚拟盘动手。--real-disk 才写真实磁盘，而且只认 Windows 所在的那块系统盘、机型必须是 MateBook E Go，
 * 先过安装前检查（gk3w_sys_gate）。不碰 BitLocker（不暂停、不要恢复密钥）、不碰 EFI 变量：Windows 的启动链不变。
 *
 * 与 LiveCD 的差别（原型阶段）：
 *   - 共用 Windows 的 ESP 那套备份 / 还原逻辑这里没有：Android 有自己的 ESP，卸载只删自己的分区。
 *   - VHD 测试时 EFI 变量不碰 —— 那本来就是这台 PC 自己的固件变量（现在也用不着）。
 *   - 盘上已经有叫 esp 的分区时拒绝（重新安装不在原型范围内）；不带救援分区。 */
#include <windows.h>
#include <winioctl.h>
#include <rpc.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "../esp.h"
#include "../fatw.h"
#include "../layout.h"
#include "../plan.h"
#include "../proto.h"
#include "../release.h"
#include "../sparse.h"
#include "disk.h"
#include "gk3core.h"
#include "win.h"
#include "zstd.h"

#define IO_CHUNK GK3W_IO_CHUNK
#define BOOT_MAX GK3W_BOOT_MAX
#define ZERO_HEAD (16u << 20)

typedef gk3w_boot bootimg;

static const char *const OUR_NAMES[] = {"esp", "misc", "metadata", "boot_a", "boot_b", "super", "userdata", "gk3rescue"};

/* ── Android 自己那块 ESP 上的文件 ─────────────────────────────────────
 * 全部内容都在内存里（启动项文本、systemd-boot、boot.img 拆出来的三段），由 fatw.c 一次写出完整的 FAT32。 */

typedef struct {
    const uint8_t *p;
    size_t n;
} esp_src;

#define ESP_FILES_MAX 12

typedef struct {
    esp_src src[ESP_FILES_MAX];
    gk3w_fat_file file[ESP_FILES_MAX];
    char path[ESP_FILES_MAX][160];
    size_t n;
    char ent[2][1024];
} esp_files;

typedef struct {
    gk3w_disk *d;
    uint64_t base;
    uint8_t *chk;
} esp_fat_ctx;

static int esp_fat_write(void *ctx, uint64_t off, const void *buf, size_t len)
{
    esp_fat_ctx *c = ctx;
    return gk3w_write_verify(c->d->h, buf, (DWORD)len, c->base + off, c->chk) ? -1 : 0;
}

static int esp_fat_read(void *ctx, const gk3w_fat_file *f, uint64_t off, void *buf, size_t len)
{
    const esp_src *s = f->src;
    (void)ctx;
    if (off > s->n || len > s->n - off)
        return -1;
    memcpy(buf, s->p + off, len);
    return 0;
}

static void esp_fat_progress(void *ctx, uint64_t done, uint64_t total)
{
    static unsigned last;
    unsigned pct = total ? 80 + (unsigned)(done * 15 / total) : 95;
    (void)ctx;
    if (pct != last) {
        gk3w_progress(pct, "bootloader");
        last = pct;
    }
}

/* 准备清单：两条 BLS 条目、systemd-boot（回落路径与 EFI/systemd 各一份，内容相同）、两个槽的 Image/dtb/ramdisk、
 * loader.conf。返回 0；machine-id 不合法或条目生成失败返回 -1。 */
static int esp_files_build(esp_files *f, const char *mid, const bootimg *bi, const uint8_t *sdboot, size_t sdboot_len)
{
    static const char *const fn[3] = {"Image", "gaokun3.dtb", "ramdisk.img"};
    const uint8_t *ksrc[3] = {bi->img + bi->b.kernel_off, bi->img + bi->b.dtb_off, bi->img + bi->b.ramdisk_off};
    const size_t klen[3] = {bi->b.kernel_size, bi->b.dtb_size, bi->b.ramdisk_size};
    size_t n = 0, sd;

    for (int k = 0; k < 2; k++) {
        int len = gk3w_esp_android_entry(f->ent[k], sizeof f->ent[k], mid, k ? 'b' : 'a', bi->cmdline);
        if (len < 0)
            return -1;
        f->src[n] = (esp_src){(const uint8_t *)f->ent[k], (size_t)len};
        snprintf(f->path[n], sizeof f->path[n], "loader/entries/%s-android-%c.conf", mid, k ? 'b' : 'a');
        f->file[n] = (gk3w_fat_file){f->path[n], (uint64_t)len, &f->src[n]};
        n++;
    }

    sd = n;
    f->src[sd] = (esp_src){sdboot, sdboot_len};
    snprintf(f->path[sd], sizeof f->path[sd], "EFI/BOOT/BOOTAA64.EFI");
    f->file[sd] = (gk3w_fat_file){f->path[sd], (uint64_t)sdboot_len, &f->src[sd]};
    n++;
    snprintf(f->path[n], sizeof f->path[n], "EFI/systemd/systemd-bootaa64.efi");
    f->file[n] = (gk3w_fat_file){f->path[n], (uint64_t)sdboot_len, &f->src[sd]};
    n++;

    for (int k = 0; k < 2; k++)
        for (int i = 0; i < 3; i++) {
            f->src[n] = (esp_src){ksrc[i], klen[i]};
            snprintf(f->path[n], sizeof f->path[n], "%s/android/slot_%c/%s", mid, k ? 'b' : 'a', fn[i]);
            f->file[n] = (gk3w_fat_file){f->path[n], (uint64_t)klen[i], &f->src[n]};
            n++;
        }

    f->src[n] = (esp_src){(const uint8_t *)gk3w_loader_conf, strlen(gk3w_loader_conf)};
    snprintf(f->path[n], sizeof f->path[n], "loader/loader.conf");
    f->file[n] = (gk3w_fat_file){f->path[n], (uint64_t)strlen(gk3w_loader_conf), &f->src[n]};
    n++;
    f->n = n;
    return 0;
}

/* 在 (base, base+bytes) 这段里写出完整的 FAT32 与 f 里的文件。失败已报 ERR（touched=yes），返回 1。 */
static int esp_write_files(gk3w_disk *d, uint64_t base, uint64_t bytes, uint64_t hidden, const esp_files *f, uint8_t *chk)
{
    gk3w_fat_params fp;
    gk3w_fat_io io;
    gk3w_fat_err fe;
    esp_fat_ctx c;
    SYSTEMTIME st;

    memset(&fp, 0, sizeof fp);
    fp.part_bytes = bytes;
    fp.sector = d->bs;
    fp.hidden = (uint32_t)hidden;
    snprintf(fp.label, sizeof fp.label, "GAOKUN3ESP");
    if (gk3w_random(&fp.volume_id, sizeof fp.volume_id))
        return gk3w_err(GK3W_TOUCHED_YES, "random", "cannot generate a FAT32 volume id", 0);
    GetLocalTime(&st);
    gk3w_fat_stamp(st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, &fp.date, &fp.time);
    c.d = d;
    c.base = base;
    c.chk = chk;
    io.ctx = &c;
    io.write = esp_fat_write;
    io.read = esp_fat_read;
    io.progress = esp_fat_progress;
    fe = gk3w_fat_build(&fp, f->file, f->n, &io);
    if (fe)
        return gk3w_err_kv(GK3W_TOUCHED_YES, fe == GK3W_FAT_READ ? "esp-read" : "esp-write", "why", gk3w_fat_strerror(fe),
                           "writing the Android EFI system partition failed: a media error, or the disk is smaller than it reports",
                           GetLastError());
    return 0;
}

/* ── 输入 ─────────────────────────────────────────────────────────── */

static int load_boot(const wchar_t *path, bootimg *bi)
{
    gk3w_boot_err e;
    memset(bi, 0, sizeof *bi);
    if (gk3w_read_file(path, &bi->img, &bi->len, BOOT_MAX))
        return gk3w_err(GK3W_TOUCHED_NA, "release-no-boot", "the release directory has no readable boot.img (or it is larger than 64 MiB)", GetLastError());
    e = gk3w_boot_check(bi);
    if (e != GK3W_BOOT_OK)
        return gk3w_err(GK3W_TOUCHED_NA, "bootimg-unpack", gk3w_boot_strerror(e), 0);
    gk3w_log("  Image       %10u bytes", bi->b.kernel_size);
    gk3w_log("  ramdisk.img %10u bytes", bi->b.ramdisk_size);
    gk3w_log("  gaokun3.dtb %10u bytes", bi->b.dtb_size);
    return 0;
}

/* ── super：zstd → sparse → 盘 ─────────────────────────────────────── */

typedef struct {
    HANDLE h;
    uint64_t base;              /* super 分区在盘上的字节偏移 */
    uint8_t *chk;               /* 读回比对用（IO_CHUNK，对齐） */
    uint8_t *pat;               /* FILL 用（IO_CHUNK，对齐） */
    int failed;                 /* -1 写失败；-2 读回不一致 */
} super_sink;

static int ss_write(void *ctx, uint64_t off, const uint8_t *data, size_t len)
{
    super_sink *s = ctx;
    int w = gk3w_write_verify(s->h, data, (DWORD)len, s->base + off, s->chk);
    if (w)
        s->failed = w;
    return w;
}

static int ss_fill(void *ctx, uint64_t off, uint64_t len, uint32_t pattern)
{
    super_sink *s = ctx;
    for (size_t i = 0; i < IO_CHUNK; i += 4)
        memcpy(s->pat + i, &pattern, 4);
    while (len) {
        size_t n = len < IO_CHUNK ? (size_t)len : IO_CHUNK;
        if (ss_write(ctx, off, s->pat, n))
            return -1;
        off += n;
        len -= n;
    }
    return 0;
}

static long file_read(void *ctx, uint8_t *buf, size_t cap)
{
    DWORD got = 0;
    if (!ReadFile((HANDLE)ctx, buf, (DWORD)(cap > 0x7fffffffu ? 0x7fffffffu : cap), &got, NULL))
        return -1;
    return (long)got;
}

/* 把 sparse 镜像（zst = 1 时先 zstd 解码）展开写出去（../release.c 的 gk3w_image_run）。sink 为 NULL 时只校验。 */
static int run_image(const wchar_t *path, int zst, uint64_t limit, const gk3w_sparse_sink *sink, int prog, const char **why,
                     uint32_t *blk_sz)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    LARGE_INTEGER fsz;
    gk3w_reader rd;
    int rc;
    *why = "open";
    if (f == INVALID_HANDLE_VALUE)
        return -1;
    if (!GetFileSizeEx(f, &fsz) || !fsz.QuadPart) {
        CloseHandle(f);
        return -1;
    }
    rd.ctx = f;
    rd.read = file_read;
    rd.size = (uint64_t)fsz.QuadPart;
    rc = gk3w_image_run(&rd, zst, limit, sink, prog, why, blk_sz);
    CloseHandle(f);
    return rc;
}

/* ── ext4（mke2fs.exe） ──────────────────────────────────────────── */

/* 用 mke2fs.exe 生成一个 android_sparse 格式的 ext4 镜像（fastboot -w 的同一种做法），大小 kib KiB。
 * mke2fs 的输出转到我们的 stderr（stdout 只留给协议记录）。 */
static int make_ext4(const wchar_t *exe, const wchar_t *out, uint64_t kib, const wchar_t *label, int no_reserve, int bs4k)
{
    wchar_t conf[MAX_PATH], cmd[MAX_PATH * 3], *slash;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa = {sizeof sa, NULL, TRUE};
    HANDLE herr = NULL, hnul;
    DWORD code = 1;
    if (wcslen(exe) >= MAX_PATH)
        return -1;
    wcscpy(conf, exe);
    slash = wcsrchr(conf, L'\\');
    if (!slash)
        return -1;
    wcscpy(slash + 1, L"mke2fs.conf");
    if (!gk3w_exists(conf) || !SetEnvironmentVariableW(L"MKE2FS_CONFIG", conf))
        return -1;
    DeleteFileW(out);
    _snwprintf(cmd, MAX_PATH * 3, L"\"%ls\" -q -t ext4 -E android_sparse,lazy_itable_init=1 %ls%ls-L %ls \"%ls\" %lluk", exe,
               bs4k ? L"-b 4096 " : L"", no_reserve ? L"-m 0 " : L"", label, out, (unsigned long long)kib);
    hnul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    if (!DuplicateHandle(GetCurrentProcess(), GetStdHandle(STD_ERROR_HANDLE), GetCurrentProcess(), &herr, 0, TRUE,
                         DUPLICATE_SAME_ACCESS))
        herr = NULL;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = hnul;
    si.hStdOutput = herr ? herr : hnul;
    si.hStdError = herr ? herr : hnul;
    if (CreateProcessW(exe, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (WaitForSingleObject(pi.hProcess, 300000) != WAIT_OBJECT_0)
            TerminateProcess(pi.hProcess, 1);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    if (herr)
        CloseHandle(herr);
    if (hnul != INVALID_HANDLE_VALUE)
        CloseHandle(hnul);
    return code == 0 && gk3w_exists(out) ? 0 : -1;
}

/* 分区开头是不是一个卷标为 label 的 ext4（超级块在 1024：魔数 0xEF53 @0x38、卷标 @0x78） */
static int check_ext4(HANDLE h, uint64_t off, const char *label, uint8_t *buf4k)
{
    if (gk3w_pread(h, buf4k, 4096, off))
        return -1;
    return buf4k[1024 + 0x38] == 0x53 && buf4k[1024 + 0x39] == 0xEF && !strncmp((char *)buf4k + 1024 + 0x78, label, 16) ? 0 : -1;
}

/* ── ESP ──────────────────────────────────────────────────────────── */

/* ── apply ────────────────────────────────────────────────────────── */

int gk3w_cmd_apply(int argc, wchar_t **argv)
{
    uint64_t num, rstart, rend, ud_mib = 0;
    const wchar_t *rel = gk3w_arg(argc, argv, L"--release"), *sdboot_path = gk3w_arg(argc, argv, L"--sdboot"),
                  *backup_dir = gk3w_arg(argc, argv, L"--backup-dir"), *mid_arg = gk3w_arg(argc, argv, L"--machine-id"),
                  *defos_arg = gk3w_arg(argc, argv, L"--default-os"), *mke2fs = gk3w_arg(argc, argv, L"--mke2fs");
    wchar_t img_meta[MAX_PATH] = L"", img_data[MAX_PATH] = L"";
    wchar_t p_boot[MAX_PATH], p_super[MAX_PATH], p_sha[MAX_PATH];
    bootimg bi;
    uint8_t *sdboot = NULL, *man = NULL, *zero = NULL, *chk = NULL, *bootbuf = NULL;
    DRIVE_LAYOUT_INFORMATION_EX *snap = NULL;
    DWORD snap_sz = 0;
    size_t sdboot_len = 0, man_len = 0;
    gk3w_disk d;
    gk3w_plan plan;
    GUID ids[GK3W_PLAN_MAX];
    uint64_t poff[GK3W_PLAN_MAX];
    const char *why = NULL;
    int defos_windows = 0, rc = 1, opened = 0, real = gk3w_flag(argc, argv, L"--real-disk");
    gk3w_sys sys;
    char mid[33];
    esp_files ef;
    size_t i_esp = SIZE_MAX;
    gk3w_touched T = GK3W_TOUCHED_NO;

    memset(&bi, 0, sizeof bi);
    memset(&ef, 0, sizeof ef);
    memset(&sys, 0, sizeof sys);
    if (gk3w_arg_u64(argc, argv, L"--disk", &num) || num > 255 || gk3w_arg_u64(argc, argv, L"--region-start", &rstart) ||
        gk3w_arg_u64(argc, argv, L"--region-end", &rend) || !rel || !sdboot_path || !backup_dir ||
        (gk3w_arg(argc, argv, L"--userdata-mib") && gk3w_arg_u64(argc, argv, L"--userdata-mib", &ud_mib)))
        return gk3w_err(T, "usage",
                        "usage: apply --disk N --region-start LBA --region-end LBA --release DIR --sdboot FILE --backup-dir DIR "
                        "[--mke2fs PATH] [--machine-id HEX32] [--default-os android|windows] [--userdata-mib N] [--real-disk]",
                        0);
    if (real) {
        gk3w_sys_read(&sys);
        if (gk3w_sys_gate(&sys, NULL, GK3W_GATE_APPLY_OWN_ESP))
            return 1;
    }
    /* 安装期间阻止系统因空闲进入睡眠状态（图形界面另有电源请求与阻止关机）；进程退出时自动撤销 */
    SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
    if (defos_arg && wcscmp(defos_arg, L"android") && wcscmp(defos_arg, L"windows"))
        return gk3w_err(T, "usage", "--default-os must be android or windows", 0);
    defos_windows = defos_arg && !wcscmp(defos_arg, L"windows");
    if (mid_arg) {
        gk3w_w2u(mid_arg, mid, sizeof mid);
        if (!gk3w_is_machine_id(mid))
            return gk3w_err(T, "usage", "--machine-id must be 32 lowercase hex digits", 0);
    } else {
        uint8_t r[16];
        if (gk3w_random(r, sizeof r))
            return gk3w_err(T, "random", "cannot generate a machine-id", 0);
        gk3w_hex(r, 16, mid);
    }

    /* ── 输入：全部在动盘之前验完 ── */
    gk3w_progress(1, "check");
    _snwprintf(p_boot, MAX_PATH, L"%ls\\boot.img", rel);
    _snwprintf(p_super, MAX_PATH, L"%ls\\super.img.zst", rel);
    _snwprintf(p_sha, MAX_PATH, L"%ls\\install-artifacts.sha256", rel);
    if (!gk3w_exists(p_super)) {
        gk3w_err(T, "release-no-super", "the release directory has no super.img.zst", 0);
        goto out;
    }
    if (gk3w_read_file(sdboot_path, &sdboot, &sdboot_len, 16u << 20) || sdboot_len < 2 || memcmp(sdboot, "MZ", 2)) {
        gk3w_err(T, "tool-missing", "systemd-boot (--sdboot) is unreadable or not a PE file", 0);
        goto out;
    }
    if (gk3w_read_file(p_sha, &man, &man_len, 1u << 20) == 0) {
        static const char *const names[] = {"boot.img", "super.img.zst"};
        const wchar_t *paths[] = {p_boot, p_super};
        gk3w_progress(1, "verify-sha");
        for (int i = 0; i < 2; i++) {
            char want[65], got[65];
            if (gk3w_manifest_hash(man, man_len, names[i], want))
                continue;
            if (gk3w_file_sha256(paths[i], got, NULL) || strcmp(want, got)) {
                gk3w_err_kv(T, "sha-mismatch", "file", names[i], "a downloaded file does not match the sha256 in the release manifest; download it again (disk not touched)", 0);
                goto out;
            }
            gk3w_log("%s: sha256 matches the release manifest", names[i]);
        }
    } else {
        gk3w_log("no install-artifacts.sha256 in the release directory, skipping the sha256 check");
    }
    if (load_boot(p_boot, &bi))
        goto out;
    gk3w_progress(1, "test-zst");
    if (run_image(p_super, 1, (uint64_t)GK3W_SUPER_MIB << 20, NULL, 0, &why, NULL)) {
        gk3w_err_kv(T, "zst-corrupt", "why", why, "super.img.zst is incomplete or not a valid sparse image; download it again (disk not touched)", 0);
        goto out;
    }
    gk3w_log("super.img.zst: full test decode passed");

    /* ── 盘与 ESP ── */
    if (gk3w_disk_open((DWORD)num, real, &d, T))
        goto out;
    opened = 1;
    /* 分区表快照：写回之前再读一次比对，中间被别的工具改过就不写（否则 SET 会把那些改动悄悄撤销） */
    snap_sz = d.laysz;
    snap = malloc(snap_sz);
    if (!snap) {
        gk3w_err(T, "nomem", "out of memory", 0);
        goto out;
    }
    memcpy(snap, d.lay, snap_sz);
    /* Android 自己那块 ESP 上要写的东西：动盘之前算一次大小（分区是方案里固定的 300 MiB） */
    if (esp_files_build(&ef, mid, &bi, sdboot, sdboot_len)) {
        gk3w_err(T, "esp-entry", "internal error: cannot generate the Android boot entries (disk not touched)", 0);
        goto out;
    }
    {
        uint64_t need = gk3w_fat_size_for(ef.file, ef.n, d.bs);
        if (!need || need > ((uint64_t)GK3W_ESP_MIB << 20)) {
            char nb[32];
            snprintf(nb, sizeof nb, "%llu", (unsigned long long)((need + (1u << 20) - 1) >> 20));
            gk3w_err_kv(T, "esp-too-small", "need_mib", nb,
                        "the system files do not fit in the Android EFI system partition (disk not touched)", 0);
            goto out;
        }
        gk3w_log("ESP: Android gets its own %u MiB FAT32 partition (esp); %llu MiB of files",
                 GK3W_ESP_MIB, (unsigned long long)((need + (1u << 20) - 1) >> 20));
    }

    /* ── 分区名查重、区间核对、方案 ── */
    gk3w_progress(2, "plan");
    {
        char dup[128] = "";
        gk3w_span parts[GK3W_MAX_PARTS], spans[GK3W_MAX_PARTS + 1];
        size_t np = 0, nf = 0;
        uint64_t uf, ul;
        int inside = 0;
        gk3w_plan_req req;
        gk3w_plan_err pe;
        for (DWORD i = 0; i < d.lay->PartitionCount; i++) {
            const PARTITION_INFORMATION_EX *p = &d.lay->PartitionEntry[i];
            wchar_t wn[GK3_GPT_NAME_CHARS + 1];
            char n[GK3_GPT_NAME_CHARS * 3 + 1];
            if (p->PartitionStyle != PARTITION_STYLE_GPT || !p->PartitionLength.QuadPart)
                continue;
            if (np < GK3W_MAX_PARTS)
                parts[np++] = (gk3w_span){(uint64_t)p->StartingOffset.QuadPart / d.bs,
                                          ((uint64_t)p->StartingOffset.QuadPart + (uint64_t)p->PartitionLength.QuadPart) / d.bs - 1};
            memcpy(wn, p->Gpt.Name, sizeof p->Gpt.Name);
            wn[GK3_GPT_NAME_CHARS] = 0;
            gk3w_w2u(wn, n, sizeof n);
            for (size_t k = 0; k < sizeof OUR_NAMES / sizeof OUR_NAMES[0]; k++)
                if (!strcmp(n, OUR_NAMES[k]) && strlen(dup) + strlen(n) + 2 < sizeof dup) {
                    if (dup[0])
                        strcat(dup, ",");
                    strcat(dup, n);
                }
        }
        if (dup[0]) {
            gk3w_err_kv(T, "partlabel-conflict", "names", dup, "the disk already has partitions with these names; Android would mount one of them at random (disk not touched)", 0);
            goto out;
        }
        gk3w_disk_usable(&d, &uf, &ul);
        if (gk3w_free_spans(uf, ul, parts, np, d.bs, 0, spans, GK3W_MAX_PARTS + 1, &nf) != GK3W_LAYOUT_OK) {
            gk3w_err(T, "disk-layout", "the existing partition table has out-of-range or overlapping entries (disk not touched)", 0);
            goto out;
        }
        for (size_t i = 0; i < nf && i < GK3W_MAX_PARTS + 1; i++)
            if (rstart >= spans[i].first && rend <= spans[i].last && rstart <= rend)
                inside = 1;
        if (!inside) {
            gk3w_err(T, "bad-region", "the selected region is not free space (disk not touched)", 0);
            goto out;
        }
        memset(&req, 0, sizeof req);
        req.sector = d.bs;
        req.region = (gk3w_span){rstart, rend};
        req.userdata_mib = ud_mib;
        req.whole = 0;
        /* Android 用自己的那块 ESP：Windows 的 ESP 与启动链一个字节都不动 */
        req.android_esp = 1;
        {
            char dn[24];
            snprintf(dn, sizeof dn, "%lu", (unsigned long)d.num);
            pe = gk3w_plan_print(&req, dn, &plan, stdout);
        }
        if (pe != GK3W_PLAN_OK) {
            gk3w_err_kv(T, "plan", "why", gk3w_plan_strerror(pe), "the selected free space is too small (disk not touched)", 0);
            goto out;
        }
    }

    /* ── metadata / userdata 的 ext4 镜像：也在动盘之前生成并完整试解 ── */
    if (mke2fs) {
        wchar_t tmp[MAX_PATH];
        struct {
            const char *name;
            wchar_t *img;
            const wchar_t *label;
            int no_reserve;
        } fs[2] = {{"metadata", img_meta, L"metadata", 0}, {"userdata", img_data, L"userdata", 1}};
        if (!GetTempPathW(MAX_PATH, tmp)) {
            gk3w_err(T, "mkfs", "cannot get the temporary directory (disk not touched)", GetLastError());
            goto out;
        }
        for (int k = 0; k < 2; k++) {
            uint64_t bytes = 0;
            for (size_t i = 0; i < plan.n; i++)
                if (!strcmp(plan.parts[i].name, fs[k].name))
                    bytes = (plan.parts[i].last - plan.parts[i].first + 1) * d.bs;
            _snwprintf(fs[k].img, MAX_PATH, L"%lsgk3w-%lu-%ls.simg", tmp, (unsigned long)GetCurrentProcessId(), fs[k].label);
            uint32_t blk = 0;
            if (!bytes || make_ext4(mke2fs, fs[k].img, bytes / 1024, fs[k].label, fs[k].no_reserve, d.bs == 4096) ||
                run_image(fs[k].img, 0, bytes, NULL, 0, &why, &blk) || blk % d.bs) {
                gk3w_err_kv(T, "mkfs", "part", fs[k].name, "mke2fs failed to create the ext4 image (disk not touched)", GetLastError());
                goto out;
            }
        }
        gk3w_log("mke2fs: metadata and userdata ext4 images created and test-decoded");
    }

    /* ── 分区表备份（GPT 主表区 + 备份表区，原样） ── */
    zero = _aligned_malloc(IO_CHUNK, 4096);
    chk = _aligned_malloc(IO_CHUNK, 4096);
    if (!zero || !chk) {
        gk3w_err(T, "nomem", "out of memory", 0);
        goto out;
    }
    memset(zero, 0, IO_CHUNK);   /* 下面清零 misc / metadata 用的就是它 */
    if (gk3w_disk_read_layout(&d) || d.lay->PartitionCount != snap->PartitionCount ||
        memcmp(&d.lay->Gpt, &snap->Gpt, sizeof snap->Gpt) ||
        memcmp(d.lay->PartitionEntry, snap->PartitionEntry, snap->PartitionCount * sizeof(PARTITION_INFORMATION_EX))) {
        gk3w_err(T, "layout-changed", "the partition table changed while preparing the install; run the installer again (disk not touched)", 0);
        goto out;
    }
    if (gk3w_gpt_backup(&d, backup_dir, L"apply", T))
        goto out;

    /* ══ 从这里起开始动盘 ══ */
    T = GK3W_TOUCHED_YES;
    gk3w_progress(5, "write-gpt");
    {
        DWORD count = 0;
        DRIVE_LAYOUT_INFORMATION_EX *lay =
            calloc(1, offsetof(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry) +
                          (d.lay->PartitionCount + plan.n) * sizeof(PARTITION_INFORMATION_EX));
        if (!lay) {
            gk3w_err(T, "nomem", "out of memory", 0);
            goto out;
        }
        lay->PartitionStyle = PARTITION_STYLE_GPT;
        lay->Gpt = d.lay->Gpt;
        for (DWORD i = 0; i < d.lay->PartitionCount; i++) {
            const PARTITION_INFORMATION_EX *p = &d.lay->PartitionEntry[i];
            if (p->PartitionStyle == PARTITION_STYLE_GPT && p->PartitionLength.QuadPart)
                lay->PartitionEntry[count++] = *p;
        }
        if (count + plan.n > d.lay->Gpt.MaxPartitionCount) {
            free(lay);
            gk3w_err(GK3W_TOUCHED_NO, "gpt-full", "the partition table is full (disk not touched)", 0);
            goto out;
        }
        for (size_t i = 0; i < plan.n; i++) {
            PARTITION_INFORMATION_EX *e = &lay->PartitionEntry[count++];
            wchar_t wn[GK3_GPT_NAME_CHARS + 1];
            memset(e, 0, sizeof *e);
            e->PartitionStyle = PARTITION_STYLE_GPT;
            e->StartingOffset.QuadPart = (LONGLONG)(plan.parts[i].first * d.bs);
            e->PartitionLength.QuadPart = (LONGLONG)((plan.parts[i].last - plan.parts[i].first + 1) * d.bs);
            /* Android 自己的 ESP 用 EFI System 类型（Windows 不认它、也不给它盘符，正好）；其余是 Linux 数据 */
            e->Gpt.PartitionType = !strcmp(plan.parts[i].name, "esp") ? GK3W_ESP_TYPE : GK3W_LINUX_DATA;
            if (UuidCreate(&e->Gpt.PartitionId) != RPC_S_OK) {
                free(lay);
                gk3w_err(GK3W_TOUCHED_NO, "uuid", "cannot generate a partition GUID (disk not touched)", 0);
                goto out;
            }
            gk3w_u2w(plan.parts[i].name, wn, GK3_GPT_NAME_CHARS + 1);
            wcsncpy(e->Gpt.Name, wn, GK3_GPT_NAME_CHARS);
            ids[i] = e->Gpt.PartitionId;
        }
        if (gk3w_disk_set_layout(&d, lay, count, T)) {
            free(lay);
            goto out;
        }
        free(lay);
        if (gk3w_disk_read_layout(&d)) {
            gk3w_err(T, "verify-layout", "re-reading the partition table after writing it failed", GetLastError());
            goto out;
        }
        for (size_t i = 0; i < plan.n; i++) {
            const PARTITION_INFORMATION_EX *p = gk3w_disk_find_part(&d, &ids[i]);
            if (!p || (uint64_t)p->StartingOffset.QuadPart != plan.parts[i].first * d.bs ||
                (uint64_t)p->PartitionLength.QuadPart != (plan.parts[i].last - plan.parts[i].first + 1) * d.bs) {
                gk3w_err_kv(T, "verify-layout", "name", plan.parts[i].name, "after writing the partition table, a new partition does not match the plan", 0);
                goto out;
            }
            poff[i] = (uint64_t)p->StartingOffset.QuadPart;
        }
    }

    {
        size_t i_misc = SIZE_MAX, i_meta = SIZE_MAX, i_boota = SIZE_MAX, i_bootb = SIZE_MAX, i_super = SIZE_MAX,
               i_data = SIZE_MAX;
        for (size_t i = 0; i < plan.n; i++) {
            const char *n = plan.parts[i].name;
            if (!strcmp(n, "esp")) i_esp = i;
            else if (!strcmp(n, "misc")) i_misc = i;
            else if (!strcmp(n, "metadata")) i_meta = i;
            else if (!strcmp(n, "boot_a")) i_boota = i;
            else if (!strcmp(n, "boot_b")) i_bootb = i;
            else if (!strcmp(n, "super")) i_super = i;
            else if (!strcmp(n, "userdata")) i_data = i;
        }
        if (i_esp == SIZE_MAX) {
            gk3w_err(T, "internal", "internal error: the plan has no esp partition", 0);
            goto out;
        }

        /* ── 15 format：清零 + misc 初始状态 ── */
        gk3w_progress(15, "format");
        {
            struct {
                size_t idx;
                uint64_t bytes;
            } z[] = {{i_misc, (uint64_t)GK3W_MISC_MIB << 20}, {i_meta, (uint64_t)GK3W_METADATA_MIB << 20}, {i_data, ZERO_HEAD}};
            /* 用 mke2fs 时 userdata 不先清零：镜像里没写的块与 fastboot -w 一样留着（ext4 用不到它们） */
            for (size_t k = 0; k < sizeof z / sizeof z[0] - (mke2fs ? 1 : 0); k++)
                for (uint64_t off = 0; off < z[k].bytes; off += IO_CHUNK) {
                    DWORD n = (DWORD)(z[k].bytes - off < IO_CHUNK ? z[k].bytes - off : IO_CHUNK);
                    int w = gk3w_write_verify(d.h, zero, n, poff[z[k].idx] + off, chk);
                    if (w) {
                        gk3w_err_kv(T, w == -1 ? "disk-write" : "disk-verify", "part", plan.parts[z[k].idx].name,
                                    w == -1 ? "zeroing failed" : "zeroed area did not read back as zero", GetLastError());
                        goto out;
                    }
                }
            if (!mke2fs)
                gk3w_log("metadata zeroed, first %u MiB of userdata zeroed: fstab 'formattable' formats them on first boot", ZERO_HEAD >> 20);
        }
        if (mke2fs) {
            struct {
                size_t idx;
                const wchar_t *img;
                const char *label;
            } fs[2] = {{i_meta, img_meta, "metadata"}, {i_data, img_data, "userdata"}};
            for (int k = 0; k < 2; k++) {
                super_sink ss = {d.h, poff[fs[k].idx], chk, _aligned_malloc(IO_CHUNK, 4096), 0};
                gk3w_sparse_sink sink = {&ss, ss_write, ss_fill};
                uint64_t bytes = (plan.parts[fs[k].idx].last - plan.parts[fs[k].idx].first + 1) * d.bs;
                int r = ss.pat ? run_image(fs[k].img, 0, bytes, &sink, 0, &why, NULL) : -1;
                _aligned_free(ss.pat);
                if (r || check_ext4(d.h, poff[fs[k].idx], fs[k].label, zero)) {
                    gk3w_err_kv(T, "mkfs", "part", fs[k].label, r ? "writing the ext4 image failed" : "after writing, the partition does not start with the expected ext4 superblock", GetLastError());
                    goto out;
                }
            }
            memset(zero, 0, IO_CHUNK);
            gk3w_log("metadata, userdata: ext4 written (from mke2fs, read back and verified; superblock magic and label correct)");
        }
        {
            uint8_t head[GK3_MISC_INIT_HEAD_SIZE], rec[GK3_REC_SIZE];
            gk3_setdef def = defos_windows ? GK3_SETDEF_WINDOWS : GK3_SETDEF_ANDROID;
            uint8_t *m = zero;   /* 64 KiB：BCB + BCAB 在 0，GK3 记录在 8 KiB，其余是零 */
            char hex[65];
            int w;
            if (gk3_misc_build_install(head, rec, 0, def)) {
                gk3w_err(T, "misc-init", "internal error: the misc initial state failed its self-check", 0);
                goto out;
            }
            memset(m, 0, GK3_MISC_READ_SIZE);
            memcpy(m, head, sizeof head);
            memcpy(m + GK3_MISC_GK3_OFF, rec, sizeof rec);
            w = gk3w_write_verify(d.h, m, GK3_MISC_READ_SIZE, poff[i_misc], chk);
            if (w) {
                gk3w_err(T, "misc-init", "writing the misc initial state failed", GetLastError());
                goto out;
            }
            gk3w_hex(head + GK3_MISC_BCAB_OFF, GK3_MISC_BCAB_SIZE, hex);
            gk3w_log("misc: MISCINIT slot=a default=%s bcab=%s", def == GK3_SETDEF_WINDOWS ? "windows" : def == GK3_SETDEF_ANDROID ? "android" : "none", hex);
            memset(zero, 0, IO_CHUNK);
        }

        /* ── 30 write-super ── */
        gk3w_progress(30, "write-super");
        {
            super_sink ss = {d.h, poff[i_super], chk, _aligned_malloc(IO_CHUNK, 4096), 0};
            gk3w_sparse_sink sink = {&ss, ss_write, ss_fill};
            uint8_t *lp = zero;
            if (!ss.pat) {
                gk3w_err(T, "nomem", "out of memory", 0);
                goto out;
            }
            if (run_image(p_super, 1, (uint64_t)GK3W_SUPER_MIB << 20, &sink, 1, &why, NULL)) {
                _aligned_free(ss.pat);
                gk3w_err_kv(T, "super-write", "why", why, ss.failed == -2 ? "super did not read back identically" : "writing super failed", GetLastError());
                goto out;
            }
            _aligned_free(ss.pat);
            /* 偏移 4096 处必须是 LP geometry 魔数 */
            if (gk3w_pread(d.h, lp, 4096, poff[i_super] + 4096) || memcmp(lp, "gDla", 4)) {
                gk3w_err(T, "super-bad-lp", "no LP geometry magic at offset 4096 of super: what was written is not a usable super", 0);
                goto out;
            }
            gk3w_log("super: LP geometry magic correct");
            memset(zero, 0, IO_CHUNK);
        }

        /* ── 70 write-boot ── */
        gk3w_progress(70, "write-boot");
        {
            size_t padded = (bi.len + d.bs - 1) / d.bs * d.bs;
            uint8_t *c2 = _aligned_malloc(padded, 4096);
            size_t targets[2] = {i_boota, i_bootb};
            bootbuf = _aligned_malloc(padded, 4096);
            if (!bootbuf || !c2) {
                _aligned_free(c2);
                gk3w_err(T, "nomem", "out of memory", 0);
                goto out;
            }
            memset(bootbuf, 0, padded);
            memcpy(bootbuf, bi.img, bi.len);
            for (int k = 0; k < 2; k++) {
                int w = gk3w_write_verify(d.h, bootbuf, (DWORD)padded, poff[targets[k]], c2);
                if (w) {
                    _aligned_free(c2);
                    gk3w_err_kv(T, w == -1 ? "disk-write" : "disk-verify", "part", plan.parts[targets[k]].name,
                                w == -1 ? "writing boot failed" : "boot did not read back identically", GetLastError());
                    goto out;
                }
            }
            _aligned_free(c2);
        }
    }

    /* ── 80 bootloader：Android 自己那块 ESP ── */
    gk3w_progress(80, "bootloader");
    {
        uint64_t esp_base = poff[i_esp];
        uint64_t esp_bytes = (plan.parts[i_esp].last - plan.parts[i_esp].first + 1) * (uint64_t)d.bs;
        if (esp_write_files(&d, esp_base, esp_bytes, plan.parts[i_esp].first, &ef, chk))
            goto out;
        gk3w_log("ESP: FAT32 written into the new esp partition (%llu MiB): systemd-boot, kernel / dtb / ramdisk for both "
                 "slots, both entries and loader.conf, each block read back and verified",
                 (unsigned long long)(esp_bytes >> 20));
    }
    gk3w_progress(100, "done");
    rc = 0;
out:
    if (img_meta[0])
        DeleteFileW(img_meta);
    if (img_data[0])
        DeleteFileW(img_data);
    if (opened)
        gk3w_disk_close(&d);
    free(snap);
    free(bi.img);
    free(sdboot);
    free(man);
    _aligned_free(zero);
    _aligned_free(chk);
    _aligned_free(bootbuf);
    return rc;
}
