/*
 * mt76_crdump.c - Minimal freestanding aarch64 read-only MT7996 MMIO CR reader
 *
 * Reads newline-separated 32-bit aligned hex MMIO addresses from stdin,
 * validates each against the verified WF_MAC / WF_PHY remap windows
 * (0x820c0000..0x820fffff and 0x83000000..0x831fffff), reads each word via
 * /sys/kernel/debug/ieee80211/phy0/mt76/{regidx,regval}, and writes
 * "0xADDR 0xVALUE\n" lines to stdout.
 *
 * SAFETY:
 * - Strictly O_RDONLY on regval; never writes any register except regidx.
 * - Never opens any other debugfs node (avoids the 5 broken mt7996e nodes).
 * - Enforces 4-byte alignment and strict MMIO window bounds.
 */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

enum {
    SYS_openat     = 56,
    SYS_close      = 57,
    SYS_read       = 63,
    SYS_write      = 64,
    SYS_exit_group = 94,
    SYS_nanosleep  = 101,
};

enum {
    AT_FDCWD = -100,
    O_RDONLY = 0,
    O_WRONLY = 1,
};

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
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

static int write_all(int fd, const char *buf, u64 len) {
    u64 off = 0;
    while (off < len) {
        i64 r = sc3(SYS_write, fd, (i64)(buf + off), (i64)(len - off));
        if (r <= 0) return -1;
        off += (u64)r;
    }
    return 0;
}

static int parse_hex_u32(const char *s, i64 n, u32 *out) {
    i64 i = 0;
    u64 v = 0;
    int digits = 0;
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i + 1 < n && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
    }
    while (i < n) {
        char c = s[i++];
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u32)(c - 'A' + 10);
        else if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0') break;
        else return -1;
        v = (v << 4) | d;
        digits++;
    }
    if (digits == 0 || digits > 8) return -1;
    *out = (u32)v;
    return 0;
}

static void fmt_hex8(u32 v, char out[10]) {
    static const char HEX[16] = "0123456789abcdef";
    out[0] = '0';
    out[1] = 'x';
    for (int i = 0; i < 8; i++) {
        out[2 + i] = HEX[(v >> (28 - 4 * i)) & 0xfu];
    }
}

static int is_allowed_cr(u32 addr) {
    if (addr & 3u) return 0;
    if (addr >= 0x820c0000u && addr <= 0x820ffffcu) return 1;
    if (addr >= 0x83000000u && addr <= 0x831ffffcu) return 1;
    return 0;
}

int c_main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    static char inbuf[65536];
    u64 inlen = 0;
    while (inlen < sizeof(inbuf) - 1) {
        i64 r = sc3(SYS_read, 0, (i64)(inbuf + inlen), (i64)(sizeof(inbuf) - 1 - inlen));
        if (r < 0) {
            write_err("err: read stdin failed\n");
            return 2;
        }
        if (r == 0) break;
        inlen += (u64)r;
    }
    inbuf[inlen] = '\0';

    int dir_fd = (int)sc4(SYS_openat, AT_FDCWD,
                          (i64)"/sys/kernel/debug/ieee80211/phy0/mt76",
                          O_RDONLY, 0);
    if (dir_fd < 0) {
        write_err("err: open mt76 debugfs dir failed\n");
        return 4;
    }

    int idx_fd = (int)sc4(SYS_openat, dir_fd, (i64)"regidx", O_WRONLY, 0);
    if (idx_fd < 0) {
        write_err("err: open regidx failed\n");
        sc1(SYS_close, dir_fd);
        return 5;
    }

    struct timespec ts = { 0, 50000 }; /* 50 us pacing */
    u32 count = 0;
    u64 pos = 0;

    while (pos < inlen) {
        while (pos < inlen && (inbuf[pos] == '\n' || inbuf[pos] == '\r' || inbuf[pos] == ' ' || inbuf[pos] == '\t')) {
            pos++;
        }
        if (pos >= inlen) break;
        u64 line_start = pos;
        while (pos < inlen && inbuf[pos] != '\n' && inbuf[pos] != '\r') {
            pos++;
        }
        u64 line_len = pos - line_start;
        if (line_len == 0 || inbuf[line_start] == '#') continue;

        u32 addr = 0;
        if (parse_hex_u32(inbuf + line_start, (i64)line_len, &addr) != 0) {
            write_err("err: bad hex address on stdin\n");
            return 3;
        }
        if (!is_allowed_cr(addr)) {
            write_err("err: address outside allowed WF_MAC/WF_PHY CR windows or unaligned\n");
            return 3;
        }

        char addrbuf[11];
        fmt_hex8(addr, addrbuf);
        addrbuf[10] = '\n';

        if (sc3(SYS_write, idx_fd, (i64)addrbuf, 11) != 11) {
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
        char valbuf[32];
        i64 rd = sc3(SYS_read, val_fd, (i64)valbuf, sizeof(valbuf) - 1);
        sc1(SYS_close, val_fd);
        if (rd <= 0) {
            write_err("err: read regval failed\n");
            return 8;
        }
        valbuf[rd] = '\0';

        u32 val = 0;
        if (parse_hex_u32(valbuf, rd, &val) != 0) {
            write_err("err: parse regval failed\n");
            return 9;
        }

        char outline[22];
        fmt_hex8(addr, outline);
        outline[10] = ' ';
        fmt_hex8(val, outline + 11);
        outline[21] = '\n';
        if (write_all(1, outline, 22) != 0) {
            write_err("err: write stdout failed\n");
            return 10;
        }

        count++;
        if ((count & 63u) == 0) {
            (void)sc2(SYS_nanosleep, (i64)&ts, 0);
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
