#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "zlib.h"

/* Minimal standalone SHA-256? No, we'll verify SHA-256 in Python and dump raw streams + CSV! */

typedef struct {
    unsigned int chain_len;
    unsigned int prev_len;
    unsigned int good_match;
    int shifted;
    unsigned int decrements;
} dec_rec_t;

static dec_rec_t g_recs[4096];
static int g_nrecs = 0;

void ibot_log_decision(unsigned int chain_len, unsigned int prev_len, unsigned int good_match, int shifted) {
    if (g_nrecs < 4096) {
        g_recs[g_nrecs].chain_len = chain_len;
        g_recs[g_nrecs].prev_len = prev_len;
        g_recs[g_nrecs].good_match = good_match;
        g_recs[g_nrecs].shifted = shifted;
        g_recs[g_nrecs].decrements = 0;
        g_nrecs++;
    }
}

void ibot_log_decrement(void) {
    if (g_nrecs > 0) {
        g_recs[g_nrecs - 1].decrements++;
    }
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <inputs_dir> <out_dir>\n", argv[0]);
        return 1;
    }
    const char *names[3] = { "text", "high_entropy", "mixed" };
    int levels[4] = { 0, 1, 6, 9 };
    char path[512];
    snprintf(path, sizeof(path), "%s/decisions.csv", argv[2]);
    FILE *df = fopen(path, "w");
    fprintf(df, "input,level,idx,chain_len,prev_len,good_match,shifted,decrements\n");

    snprintf(path, sizeof(path), "%s/streams.txt", argv[2]);
    FILE *sf = fopen(path, "w");

    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s.bin", argv[1], names[i]);
        FILE *f = fopen(path, "rb");
        if (!f) { perror(path); return 1; }
        fseek(f, 0, SEEK_END);
        long sz = ftell(f);
        fseek(f, 0, SEEK_SET);
        Bytef *src = (Bytef *)malloc((size_t)sz);
        fread(src, 1, (size_t)sz, f);
        fclose(f);

        for (int j = 0; j < 4; j++) {
            int lvl = levels[j];
            uLongf dst_len = compressBound((uLong)sz);
            Bytef *dst = (Bytef *)malloc(dst_len);
            g_nrecs = 0;
            int rc = compress2(dst, &dst_len, src, (uLong)sz, lvl);
            if (rc != Z_OK) { fprintf(stderr, "compress2 failed: %d\n", rc); return 1; }

            /* Write raw compressed stream */
            snprintf(path, sizeof(path), "%s/%s_L%d.z", argv[2], names[i], lvl);
            FILE *of = fopen(path, "wb");
            fwrite(dst, 1, dst_len, of);
            fclose(of);

            int shifts = 0, zero_dec = 0, shift_zero_dec = 0;
            unsigned int shift_max_dec = 0;
            for (int k = 0; k < g_nrecs; k++) {
                fprintf(df, "%s,%d,%d,%u,%u,%u,%d,%u\n",
                        names[i], lvl, k, g_recs[k].chain_len, g_recs[k].prev_len,
                        g_recs[k].good_match, g_recs[k].shifted, g_recs[k].decrements);
                if (g_recs[k].shifted) {
                    shifts++;
                    if (g_recs[k].decrements == 0) shift_zero_dec++;
                    if (g_recs[k].decrements > shift_max_dec) shift_max_dec = g_recs[k].decrements;
                }
                if (g_recs[k].decrements == 0) zero_dec++;
            }
            fprintf(sf, "%s %d %lu %d %d %d %d %u\n",
                    names[i], lvl, (unsigned long)dst_len, g_nrecs, shifts, zero_dec, shift_zero_dec, shift_max_dec);
            free(dst);
        }
        free(src);
    }

    /* 33rd candidate test: 30 and 31 copies of "BCD?" */
    for (int copies = 30; copies <= 31; copies++) {
        const char *pre = "!BCDEFGHIJKLMNOPQRSTUVWXYZ!ABCDEFGH!";
        const char *rep = "BCD?";
        const char *suf = "^ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        size_t len = strlen(pre) + (size_t)copies * 4 + strlen(suf);
        Bytef *buf = (Bytef *)malloc(len);
        size_t pos = 0;
        memcpy(buf + pos, pre, strlen(pre)); pos += strlen(pre);
        for (int c = 0; c < copies; c++) { memcpy(buf + pos, rep, 4); pos += 4; }
        memcpy(buf + pos, suf, strlen(suf)); pos += strlen(suf);

        uLongf dst_len = compressBound((uLong)len);
        Bytef *dst = (Bytef *)malloc(dst_len);
        g_nrecs = 0;
        int rc = compress2(dst, &dst_len, buf, (uLong)len, 6);
        if (rc != Z_OK) return 1;
        /* Verify round-trip decompress */
        Bytef *chk = (Bytef *)malloc(len);
        uLongf chk_len = (uLongf)len;
        if (uncompress(chk, &chk_len, dst, dst_len) != Z_OK || chk_len != len || memcmp(chk, buf, len) != 0) {
            fprintf(stderr, "33rd candidate round-trip FAILED!\n");
            return 2;
        }
        fprintf(sf, "cand33_%d 6 %lu %d 0 0 0 0\n", copies, (unsigned long)dst_len, (int)len);
        free(chk);
        free(dst);
        free(buf);
    }

    fclose(df);
    fclose(sf);
    return 0;
}
