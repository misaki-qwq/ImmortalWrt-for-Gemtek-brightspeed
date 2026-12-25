/*
 * mt76_regdump.c - Minimal freestanding aarch64 read-only MT7996 WM RAM dumper
 *
 * Reads 32-bit aligned words strictly within verified mt7996_mem_regions via
 * /sys/kernel/debug/ieee80211/phy0/mt76/{regidx,regval} and streams raw
 * little-endian binary bytes to stdout.
 *
 * SAFETY:
 * - Opens regval strictly O_RDONLY (never writes any register except regidx).
 * - Never opens any other debugfs node (avoids the 5 broken mt7996e nodes).
 * - Enforces 4-byte alignment and strict bounds against mt7996_mem_regions.
 *
 * Build:
 *   aarch64-linux-gnu-gcc -nostdlib -static -O2 -Wall -Wextra \
 *       -fno-builtin -o scripts/mt76_regdump scripts/mt76_regdump.c
 *
 * Usage:
 *   mt76_regdump <start_hex> <len_hex> [yield_interval_words]
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

enum {
    SYS_openat     = 56,
    SYS_close      = 57,
    SYS_lseek      = 62,
    SYS_read       = 63,
    SYS_write      = 64,
    SYS_exit_group = 94,
    SYS_nanosleep  = 101,
};

enum {
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY = 1,
    SEEK_SET = 0,
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

struct mem_window {
    u32 start;
    u32 end; /* exclusive */
};

/* Verified mt7996_coredump_get_mem_layout() windows (CRAM0+CRAM1 contiguous) */
static const struct mem_window VALID_WINDOWS[] = {
    { 0x00400000u, 0x00468000u }, /* SRAM  (len 0x00068000) */
    { 0x00800000u, 0x00850000u }, /* ULM0  (len 0x00050000) */
    { 0x00900000u, 0x00938000u }, /* ULM1  (len 0x00038000) */
    { 0x02200000u, 0x02240000u }, /* ULM2  (len 0x00040000) */
    { 0xe0000000u, 0xe027c000u }, /* CRAM0 (0xe0000000..0xe0160000) + CRAM1 (0xe0160000..0xe027c000) */
};

static inline i64 sc1(i64 n, i64 a0) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}

static inline i64 sc2(i64 n, i64 a0, i64 a1) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory");
    return x0;
}

static inline i64 sc3(i64 n, i64 a0, i64 a1, i64 a2) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static inline i64 sc4(i64 n, i64 a0, i64 a1, i64 a2, i64 a3) {
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

static void write_err(const char *s) {
    u64 len = 0;
    while (s[len]) len++;
    (void)sc3(SYS_write, 2, (i64)s, (i64)len);
}

static int write_all(int fd, const u8 *buf, u64 len) {
    u64 off = 0;
    while (off < len) {
        i64 r = sc3(SYS_write, fd, (i64)(buf + off), (i64)(len - off));
        if (r <= 0) return -1;
        off += (u64)r;
    }
    return 0;
}

static int parse_u32(const char *s, u32 *out) {
    u64 v = 0;
    int base = 10;
    if (!s || !s[0]) return -1;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    }
    if (!s[0]) return -1;
    while (*s) {
        char c = *s++;
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else return -1;
        v = v * (u64)base + d;
        if (v > 0xffffffffULL) return -1;
    }
    *out = (u32)v;
    return 0;
}

static int parse_hex_buf(const char *buf, i64 n, u32 *out) {
    i64 i = 0;
    u64 v = 0;
    int digits = 0;
    while (i < n && (buf[i] == ' ' || buf[i] == '\t')) i++;
    if (i + 1 < n && buf[i] == '0' && (buf[i + 1] == 'x' || buf[i + 1] == 'X')) {
        i += 2;
    }
    while (i < n) {
        char c = buf[i++];
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else if (c == '\n' || c == '\r' || c == ' ' || c == '\0') break;
        else return -1;
        v = (v << 4) | d;
        digits++;
    }
    if (digits == 0 || digits > 8) return -1;
    *out = (u32)v;
    return 0;
}

static void fmt_hex_addr(u32 addr, char out[12]) {
    static const char HEX[16] = "0123456789abcdef";
    out[0] = '0';
    out[1] = 'x';
    for (int i = 0; i < 8; i++) {
        out[2 + i] = HEX[(addr >> (28 - 4 * i)) & 0xfu];
    }
    out[10] = '\n';
    out[11] = '\0';
}

static int in_valid_window(u32 start, u32 len) {
    u64 end = (u64)start + (u64)len;
    if ((start & 3u) || (len & 3u) || len == 0 || end > 0x100000000ULL) {
        return 0;
    }
    u64 count = sizeof(VALID_WINDOWS) / sizeof(VALID_WINDOWS[0]);
    for (u64 i = 0; i < count; i++) {
        if (start >= VALID_WINDOWS[i].start && end <= (u64)VALID_WINDOWS[i].end) {
            return 1;
        }
    }
    return 0;
}

int c_main(int argc, char **argv) {
    u32 start = 0, len = 0, yield_every = 4096;
    if (argc < 3 || argc > 4) {
        write_err("usage: mt76_regdump <start_hex> <len_hex> [yield_words]\n");
        return 2;
    }
    if (parse_u32(argv[1], &start) != 0 || parse_u32(argv[2], &len) != 0) {
        write_err("err: invalid start or len\n");
        return 2;
    }
    if (argc == 4 && parse_u32(argv[3], &yield_every) != 0) {
        write_err("err: invalid yield_words\n");
        return 2;
    }
    if (!in_valid_window(start, len)) {
        write_err("err: range outside verified mt7996_mem_regions or unaligned\n");
        return 3;
    }

    int dir_fd = (int)sc4(SYS_openat, AT_FDCWD,
                          (i64)"/sys/kernel/debug/ieee80211/phy0/mt76",
                          O_RDONLY, 0);
    if (dir_fd < 0) {
        write_err("err: open mt76 debugfs dir failed\n");
        return 4;
    }

    /* Probe whether single-fd lseek works or per-word openat is needed */
    int idx_fd = (int)sc4(SYS_openat, dir_fd, (i64)"regidx", O_WRONLY, 0);
    if (idx_fd < 0) {
        write_err("err: open regidx failed\n");
        sc1(SYS_close, dir_fd);
        return 5;
    }

    static u8 outbuf[4096];
    u32 outpos = 0;
    u32 words = len >> 2;
    struct timespec ts = { 0, 100000 }; /* 100 us */

    for (u32 i = 0; i < words; i++) {
        u32 addr = start + (i << 2);
        char addrbuf[12];
        char valbuf[32];
        fmt_hex_addr(addr, addrbuf);

        i64 wr = sc3(SYS_write, idx_fd, (i64)addrbuf, 11);
        if (wr != 11) {
            /* Fallback: reopen regidx in case f_pos matters */
            sc1(SYS_close, idx_fd);
            idx_fd = (int)sc4(SYS_openat, dir_fd, (i64)"regidx", O_WRONLY, 0);
            if (idx_fd < 0 || sc3(SYS_write, idx_fd, (i64)addrbuf, 11) != 11) {
                write_err("err: write regidx failed\n");
                return 6;
            }
        }

        int val_fd = (int)sc4(SYS_openat, dir_fd, (i64)"regval", O_RDONLY, 0);
        if (val_fd < 0) {
            write_err("err: open regval failed\n");
            return 7;
        }
        i64 rd = sc3(SYS_read, val_fd, (i64)valbuf, sizeof(valbuf) - 1);
        sc1(SYS_close, val_fd);
        if (rd <= 0) {
            write_err("err: read regval failed\n");
            return 8;
        }
        valbuf[rd] = '\0';

        u32 val = 0;
        if (parse_hex_buf(valbuf, rd, &val) != 0) {
            write_err("err: parse regval failed\n");
            return 9;
        }

        outbuf[outpos + 0] = (u8)(val & 0xffu);
        outbuf[outpos + 1] = (u8)((val >> 8) & 0xffu);
        outbuf[outpos + 2] = (u8)((val >> 16) & 0xffu);
        outbuf[outpos + 3] = (u8)((val >> 24) & 0xffu);
        outpos += 4;

        if (outpos == sizeof(outbuf)) {
            if (write_all(1, outbuf, outpos) != 0) {
                write_err("err: write stdout failed\n");
                return 10;
            }
            outpos = 0;
        }

        if (yield_every > 0 && i > 0 && (i % yield_every) == 0) {
            (void)sc2(SYS_nanosleep, (i64)&ts, 0);
        }
    }

    if (outpos > 0) {
        if (write_all(1, outbuf, outpos) != 0) {
            write_err("err: write stdout failed\n");
            return 10;
        }
    }

    sc1(SYS_close, idx_fd);
    sc1(SYS_close, dir_fd);
    return 0;
}

__asm__(
    ".text\n"
    ".global _start\n"
    "_start:\n"
    "  ldr x0, [sp]\n"
    "  add x1, sp, #8\n"
    "  bl c_main\n"
    "  mov x8, #94\n"
    "  svc #0\n"
);
