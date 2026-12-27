/*
 * rubun_sqlite_ext.c — Portable SIMD/NEON/SSE2 SQLite3 Loadable Extension
 *
 * Registers an exact SQLite-compatible ASCII case-insensitive `like` function
 * (2-arg and 3-arg ESCAPE) via the official SQLite loadable extension API
 * (`sqlite3_api_routines`), replacing SQLite's byte-by-byte `strcspn` /
 * `patternCompare` loop with 16-byte SIMD anchor scanning.
 *
 * Exact SQLite semantics preserved:
 *   - NULL propagation (any NULL arg -> NULL result)
 *   - ASCII-only case folding ('A'..'Z' <-> 'a'..'z'; bytes >= 0x80 matched exact)
 *   - UTF-8 character stepping for '_' wildcard (SQLITE_SKIP_UTF8)
 *   - 3-arg ESCAPE validation (must be exactly 1 UTF-8 char)
 *   - SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define RUBUN_SQLITE_NEON 1
#elif defined(__SSE2__)
#include <emmintrin.h>
#define RUBUN_SQLITE_SSE2 1
#endif

/* Minimal binary-stable SQLite3 C API definitions (stable across all SQLite 3.x).
 * Only the first ~125 slots of sqlite3_api_routines are referenced; SQLite strictly
 * appends new slots at the end and preserves all existing slot offsets. */
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_context sqlite3_context;
typedef struct sqlite3_value sqlite3_value;
typedef int64_t sqlite3_int64;

#define SQLITE_OK                     0
#define SQLITE_OK_LOAD_PERMANENTLY    (SQLITE_OK | (1 << 8))
#define SQLITE_NULL                   5
#define SQLITE_UTF8           1
#define SQLITE_DETERMINISTIC  0x000000800
#define SQLITE_DIRECTONLY     0x000080000
#define SQLITE_INNOCUOUS      0x000200000

typedef void (*rubun_xFunc)(sqlite3_context *, int, sqlite3_value **);
typedef void (*rubun_xStep)(sqlite3_context *, int, sqlite3_value **);
typedef void (*rubun_xFinal)(sqlite3_context *);
typedef void (*rubun_xDestroy)(void *);

/* Exact prefix of official sqlite3_api_routines from <sqlite3ext.h> up to create_function_v2. */
typedef struct rubun_sqlite3_api_routines {
    void * (*aggregate_context)(sqlite3_context*, int nBytes); /* 0 */
    void *unused_1;  /* aggregate_count */
    void *unused_2;  /* bind_blob */
    void *unused_3;  /* bind_double */
    void *unused_4;  /* bind_int */
    void *unused_5;  /* bind_int64 */
    void *unused_6;  /* bind_null */
    void *unused_7;  /* bind_parameter_count */
    void *unused_8;  /* bind_parameter_index */
    void *unused_9;  /* bind_parameter_name */
    void *unused_10; /* bind_text */
    void *unused_11; /* bind_text16 */
    void *unused_12; /* bind_value */
    void *unused_13; /* busy_handler */
    void *unused_14; /* busy_timeout */
    void *unused_15; /* changes */
    void *unused_16; /* close */
    void *unused_17; /* collation_needed */
    void *unused_18; /* collation_needed16 */
    void *unused_19; /* column_blob */
    void *unused_20; /* column_bytes */
    void *unused_21; /* column_bytes16 */
    void *unused_22; /* column_count */
    void *unused_23; /* column_database_name */
    void *unused_24; /* column_database_name16 */
    void *unused_25; /* column_decltype */
    void *unused_26; /* column_decltype16 */
    void *unused_27; /* column_double */
    void *unused_28; /* column_int */
    void *unused_29; /* column_int64 */
    void *unused_30; /* column_name */
    void *unused_31; /* column_name16 */
    void *unused_32; /* column_origin_name */
    void *unused_33; /* column_origin_name16 */
    void *unused_34; /* column_table_name */
    void *unused_35; /* column_table_name16 */
    void *unused_36; /* column_text */
    void *unused_37; /* column_text16 */
    void *unused_38; /* column_type */
    void *unused_39; /* column_value */
    void *unused_40; /* commit_hook */
    void *unused_41; /* complete */
    void *unused_42; /* complete16 */
    void *unused_43; /* create_collation */
    void *unused_44; /* create_collation16 */
    int (*create_function)(sqlite3*, const char*, int, int, void*, rubun_xFunc, rubun_xStep, rubun_xFinal); /* 45 */
    void *unused_46; /* create_function16 */
    void *unused_47; /* create_module */
    void *unused_48; /* data_count */
    void *unused_49; /* db_handle */
    void *unused_50; /* declare_vtab */
    void *unused_51; /* enable_shared_cache */
    void *unused_52; /* errcode */
    void *unused_53; /* errmsg */
    void *unused_54; /* errmsg16 */
    void *unused_55; /* exec */
    void *unused_56; /* expired */
    void *unused_57; /* finalize */
    void *unused_58; /* free */
    void *unused_59; /* free_table */
    void *unused_60; /* get_autocommit */
    void *unused_61; /* get_auxdata */
    void *unused_62; /* get_table */
    void *unused_63; /* global_recover */
    void *unused_64; /* interruptx */
    void *unused_65; /* last_insert_rowid */
    void *unused_66; /* libversion */
    void *unused_67; /* libversion_number */
    void *unused_68; /* malloc */
    void *unused_69; /* mprintf */
    void *unused_70; /* open */
    void *unused_71; /* open16 */
    void *unused_72; /* prepare */
    void *unused_73; /* prepare16 */
    void *unused_74; /* profile */
    void *unused_75; /* progress_handler */
    void *unused_76; /* realloc */
    void *unused_77; /* reset */
    void *unused_78; /* result_blob */
    void *unused_79; /* result_double */
    void (*result_error)(sqlite3_context*, const char*, int); /* 80 */
    void *unused_81; /* result_error16 */
    void (*result_int)(sqlite3_context*, int); /* 82 */
    void *unused_83; /* result_int64 */
    void (*result_null)(sqlite3_context*); /* 84 */
    void *unused_85; /* result_text */
    void *unused_86; /* result_text16 */
    void *unused_87; /* result_text16be */
    void *unused_88; /* result_text16le */
    void *unused_89; /* result_value */
    void *unused_90; /* rollback_hook */
    void *unused_91; /* set_authorizer */
    void *unused_92; /* set_auxdata */
    void *unused_93; /* xsnprintf */
    void *unused_94; /* step */
    void *unused_95; /* table_column_metadata */
    void *unused_96; /* thread_cleanup */
    void *unused_97; /* total_changes */
    void *unused_98; /* trace */
    void *unused_99; /* transfer_bindings */
    void *unused_100; /* update_hook */
    void *unused_101; /* user_data */
    void *unused_102; /* value_blob */
    int (*value_bytes)(sqlite3_value*); /* 103 */
    void *unused_104; /* value_bytes16 */
    void *unused_105; /* value_double */
    void *unused_106; /* value_int */
    void *unused_107; /* value_int64 */
    void *unused_108; /* value_numeric_type */
    const unsigned char *(*value_text)(sqlite3_value*); /* 109 */
    void *unused_110; /* value_text16 */
    void *unused_111; /* value_text16be */
    void *unused_112; /* value_text16le */
    int (*value_type)(sqlite3_value*); /* 113 */
    void *unused_114; /* vmprintf */
    void *unused_115; /* overload_function */
    void *unused_116; /* prepare_v2 */
    void *unused_117; /* prepare16_v2 */
    void *unused_118; /* clear_bindings */
    void *unused_119; /* create_module_v2 */
    void *unused_120; /* bind_zeroblob */
    void *unused_121; /* blob_bytes */
    void *unused_122; /* blob_close */
    void *unused_123; /* blob_open */
    void *unused_124; /* blob_read */
    void *unused_125; /* blob_write */
    void *unused_126; /* create_collation_v2 */
    void *unused_127; /* file_control */
    void *unused_128; /* memory_highwater */
    void *unused_129; /* memory_used */
    void *unused_130; /* mutex_alloc */
    void *unused_131; /* mutex_enter */
    void *unused_132; /* mutex_free */
    void *unused_133; /* mutex_leave */
    void *unused_134; /* mutex_try */
    void *unused_135; /* open_v2 */
    void *unused_136; /* release_memory */
    void *unused_137; /* result_error_nomem */
    void *unused_138; /* result_error_toobig */
    void *unused_139; /* sleep */
    void *unused_140; /* soft_heap_limit */
    void *unused_141; /* vfs_find */
    void *unused_142; /* vfs_register */
    void *unused_143; /* vfs_unregister */
    void *unused_144; /* xthreadsafe */
    void *unused_145; /* result_zeroblob */
    void *unused_146; /* result_error_code */
    void *unused_147; /* test_control */
    void *unused_148; /* randomness */
    void *unused_149; /* context_db_handle */
    void *unused_150; /* extended_result_codes */
    void *unused_151; /* limit */
    void *unused_152; /* next_stmt */
    void *unused_153; /* sql */
    void *unused_154; /* status */
    void *unused_155; /* backup_finish */
    void *unused_156; /* backup_init */
    void *unused_157; /* backup_pagecount */
    void *unused_158; /* backup_remaining */
    void *unused_159; /* backup_step */
    void *unused_160; /* compileoption_get */
    void *unused_161; /* compileoption_used */
    int (*create_function_v2)(sqlite3*, const char*, int, int, void*, rubun_xFunc, rubun_xStep, rubun_xFinal, rubun_xDestroy); /* 162 */
    void *unused_163; /* db_config */
    void *unused_164; /* db_mutex */
    void *unused_165; /* db_status */
    void *unused_166; /* extended_errcode */
    void *unused_167; /* log */
    void *unused_168; /* soft_heap_limit64 */
    void *unused_169; /* sourceid */
    void *unused_170; /* stmt_status */
    void *unused_171; /* strnicmp */
    void *unused_172; /* unlock_notify */
    void *unused_173; /* wal_autocheckpoint */
    void *unused_174; /* wal_checkpoint */
    void *unused_175; /* wal_hook */
    void *unused_176; /* blob_reopen */
    void *unused_177; /* vtab_config */
    void *unused_178; /* vtab_on_conflict */
    void *unused_179; /* close_v2 */
    void *unused_180; /* db_filename */
    void *unused_181; /* db_readonly */
    void *unused_182; /* db_release_memory */
    void *unused_183; /* errstr */
    void *unused_184; /* stmt_busy */
    void *unused_185; /* stmt_readonly */
    void *unused_186; /* stricmp */
    void *unused_187; /* uri_boolean */
    void *unused_188; /* uri_int64 */
    void *unused_189; /* uri_parameter */
    void *unused_190; /* xvsnprintf */
    void *unused_191; /* wal_checkpoint_v2 */
    int (*auto_extension)(void (*)(void)); /* 192 */
} rubun_sqlite3_api_routines;

static const rubun_sqlite3_api_routines *g_api = NULL;
static int g_auto_registered = 0;

static inline uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c;
}

static inline size_t utf8_char_len(const uint8_t *p, size_t rem) {
    if (rem == 0) return 0;
    if (p[0] < 0x80) return 1;
    size_t n = 1;
    while (n < rem && (p[n] & 0xC0) == 0x80) n++;
    return n;
}

/* Case-insensitive ASCII byte equality for length n (pat bytes already lowered). */
static inline int ascii_ci_eq_lowered(const uint8_t *hay, const uint8_t *pat_lo, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (ascii_lower(hay[i]) != pat_lo[i]) return 0;
    }
    return 1;
}

/* SIMD case-insensitive substring search: finds first index >= 0 in hay[0..hlen)
 * matching pat_lo[0..plen) (already ASCII-lowercased, plen >= 1). Returns -1 if not found. */
static ptrdiff_t simd_find_ci(const uint8_t *hay, size_t hlen, const uint8_t *pat_lo, size_t plen) {
    if (plen == 0) return 0;
    if (plen > hlen) return -1;
    const uint8_t first = pat_lo[0];
    const uint8_t last = pat_lo[plen - 1];
    const size_t limit = hlen - plen + 1;
    size_t i = 0;

#if defined(RUBUN_SQLITE_NEON)
    const uint8x16_t v_A = vdupq_n_u8('A');
    const uint8x16_t v_Z = vdupq_n_u8('Z');
    const uint8x16_t v_20 = vdupq_n_u8(0x20);
    const uint8x16_t v_first = vdupq_n_u8(first);
    const uint8x16_t v_last = vdupq_n_u8(last);

    if (plen == 1) {
        while (i + 16 <= hlen) {
            uint8x16_t v = vld1q_u8(hay + i);
            uint8x16_t is_up = vandq_u8(vcgeq_u8(v, v_A), vcleq_u8(v, v_Z));
            uint8x16_t lo = vorrq_u8(v, vandq_u8(is_up, v_20));
            uint8x16_t eq = vceqq_u8(lo, v_first);
            if (vmaxvq_u8(eq) != 0) {
                for (size_t k = 0; k < 16; k++) {
                    if (ascii_lower(hay[i + k]) == first) return (ptrdiff_t)(i + k);
                }
            }
            i += 16;
        }
    } else {
        while (i + 16 <= limit) {
            uint8x16_t v0 = vld1q_u8(hay + i);
            uint8x16_t up0 = vandq_u8(vcgeq_u8(v0, v_A), vcleq_u8(v0, v_Z));
            uint8x16_t lo0 = vorrq_u8(v0, vandq_u8(up0, v_20));
            uint8x16_t eq0 = vceqq_u8(lo0, v_first);
            if (vmaxvq_u8(eq0) != 0) {
                uint8x16_t v1 = vld1q_u8(hay + i + plen - 1);
                uint8x16_t up1 = vandq_u8(vcgeq_u8(v1, v_A), vcleq_u8(v1, v_Z));
                uint8x16_t lo1 = vorrq_u8(v1, vandq_u8(up1, v_20));
                uint8x16_t both = vandq_u8(eq0, vceqq_u8(lo1, v_last));
                if (vmaxvq_u8(both) != 0) {
                    for (size_t k = 0; k < 16; k++) {
                        if (ascii_lower(hay[i + k]) == first &&
                            ascii_lower(hay[i + k + plen - 1]) == last &&
                            (plen <= 2 || ascii_ci_eq_lowered(hay + i + k + 1, pat_lo + 1, plen - 2))) {
                            return (ptrdiff_t)(i + k);
                        }
                    }
                }
            }
            i += 16;
        }
    }
#elif defined(RUBUN_SQLITE_SSE2)
    const __m128i v_A_m1 = _mm_set1_epi8((char)('A' - 1));
    const __m128i v_Z_p1 = _mm_set1_epi8((char)('Z' + 1));
    const __m128i v_20 = _mm_set1_epi8(0x20);
    const __m128i v_first = _mm_set1_epi8((char)first);
    const __m128i v_last = _mm_set1_epi8((char)last);

    while (i + 16 <= limit) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(hay + i));
        __m128i is_up0 = _mm_and_si128(_mm_cmpgt_epi8(v0, v_A_m1), _mm_cmpgt_epi8(v_Z_p1, v0));
        __m128i lo0 = _mm_or_si128(v0, _mm_and_si128(is_up0, v_20));
        int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(lo0, v_first));
        if (mask != 0) {
            if (plen > 1) {
                __m128i v1 = _mm_loadu_si128((const __m128i *)(hay + i + plen - 1));
                __m128i is_up1 = _mm_and_si128(_mm_cmpgt_epi8(v1, v_A_m1), _mm_cmpgt_epi8(v_Z_p1, v1));
                __m128i lo1 = _mm_or_si128(v1, _mm_and_si128(is_up1, v_20));
                mask &= _mm_movemask_epi8(_mm_cmpeq_epi8(lo1, v_last));
            }
            while (mask != 0) {
                int bit = __builtin_ctz((unsigned)mask);
                if (plen <= 2 || ascii_ci_eq_lowered(hay + i + (size_t)bit + 1, pat_lo + 1, plen - 2)) {
                    return (ptrdiff_t)(i + (size_t)bit);
                }
                mask &= mask - 1;
            }
        }
        i += 16;
    }
#endif

    for (; i < limit; i++) {
        if (ascii_lower(hay[i]) == first &&
            (plen == 1 || (ascii_lower(hay[i + plen - 1]) == last &&
                           (plen <= 2 || ascii_ci_eq_lowered(hay + i + 1, pat_lo + 1, plen - 2))))) {
            return (ptrdiff_t)i;
        }
    }
    return -1;
}

/* Iterative fallback matcher for deeply nested wildcard patterns (0 stack growth).
 * Exact SQLite ASCII-CI + UTF-8 + ESCAPE semantics without recursion. */
static int like_match_ci_iter(const uint8_t *pat, size_t plen,
                              const uint8_t *str, size_t slen,
                              int has_esc, const uint8_t *esc_bytes, size_t esc_len) {
    size_t pi = 0, si = 0;
    size_t star_pi = (size_t)-1;
    size_t star_si = 0;

    while (si < slen) {
        if (pi < plen) {
            if (has_esc && pi + esc_len <= plen && memcmp(pat + pi, esc_bytes, esc_len) == 0) {
                if (pi + esc_len >= plen) return 0;
                size_t lit_pi = pi + esc_len;
                size_t clen = utf8_char_len(pat + lit_pi, plen - lit_pi);
                int ok = 0;
                if (si + clen <= slen) {
                    ok = (clen == 1)
                        ? (ascii_lower(str[si]) == ascii_lower(pat[lit_pi]))
                        : (memcmp(str + si, pat + lit_pi, clen) == 0);
                }
                if (ok) {
                    pi = lit_pi + clen;
                    si += clen;
                    continue;
                }
            } else if (pat[pi] == '%') {
                while (pi < plen && !(has_esc && pi + esc_len <= plen && memcmp(pat + pi, esc_bytes, esc_len) == 0) && pat[pi] == '%') {
                    pi++;
                }
                if (pi >= plen) return 1;
                star_pi = pi;
                star_si = si;
                continue;
            } else if (pat[pi] == '_') {
                si += utf8_char_len(str + si, slen - si);
                pi++;
                continue;
            } else {
                size_t clen = utf8_char_len(pat + pi, plen - pi);
                int ok = 0;
                if (si + clen <= slen) {
                    ok = (clen == 1)
                        ? (ascii_lower(str[si]) == ascii_lower(pat[pi]))
                        : (memcmp(str + si, pat + pi, clen) == 0);
                }
                if (ok) {
                    pi += clen;
                    si += clen;
                    continue;
                }
            }
        }
        if (star_pi != (size_t)-1) {
            star_si += utf8_char_len(str + star_si, slen - star_si);
            si = star_si;
            pi = star_pi;
            continue;
        }
        return 0;
    }
    while (pi < plen && !(has_esc && pi + esc_len <= plen && memcmp(pat + pi, esc_bytes, esc_len) == 0) && pat[pi] == '%') {
        pi++;
    }
    return (pi == plen) ? 1 : 0;
}

/* Tri-state return: 1 = MATCH, 0 = NOMATCH at this offset, -1 = ABORT (no later offset can match). */
static int like_match_ci_depth(const uint8_t *pat, size_t plen,
                               const uint8_t *str, size_t slen,
                               int has_esc, const uint8_t *esc_bytes, size_t esc_len,
                               int depth) {
    if (depth > 64) {
        return like_match_ci_iter(pat, plen, str, slen, has_esc, esc_bytes, esc_len) ? 1 : -1;
    }
    size_t pi = 0, si = 0;

    /* Fast path: %literal% (with no '_' and no escape) — overwhelmingly the #1 SQLite LIKE shape! */
    if (!has_esc && plen >= 2 && pat[0] == '%' && pat[plen - 1] == '%') {
        size_t inner_len = plen - 2;
        if (inner_len == 0) return 1;
        if (inner_len <= 128) {
            uint8_t lo[128];
            int pure_lit = 1;
            for (size_t k = 0; k < inner_len; k++) {
                uint8_t c = pat[1 + k];
                if (c == '%' || c == '_') {
                    pure_lit = 0;
                    break;
                }
                lo[k] = ascii_lower(c);
            }
            if (pure_lit) {
                return simd_find_ci(str, slen, lo, inner_len) >= 0 ? 1 : -1;
            }
        }
    }

    while (pi < plen) {
        uint8_t pc = pat[pi];
        if (has_esc && pi + esc_len <= plen && memcmp(pat + pi, esc_bytes, esc_len) == 0) {
            pi += esc_len;
            if (pi >= plen) {
                /* Trailing escape matches literal escape or fails like SQLite */
                return -1;
            }
            size_t clen = utf8_char_len(pat + pi, plen - pi);
            if (si + clen > slen) return -1;
            if (clen == 1) {
                if (ascii_lower(str[si]) != ascii_lower(pat[pi])) return 0;
            } else {
                if (memcmp(str + si, pat + pi, clen) != 0) return 0;
            }
            pi += clen;
            si += clen;
            continue;
        }

        if (pc == '%') {
            /* Collapse consecutive '%' and consume mandatory '_' characters */
            pi++;
            while (pi < plen) {
                if (has_esc && pi + esc_len <= plen && memcmp(pat + pi, esc_bytes, esc_len) == 0) {
                    break;
                }
                if (pat[pi] == '%') {
                    pi++;
                } else if (pat[pi] == '_') {
                    if (si >= slen) return -1;
                    si += utf8_char_len(str + si, slen - si);
                    pi++;
                } else {
                    break;
                }
            }
            if (pi >= plen) return 1; /* Trailing '%' matches rest of string */

            /* Extract literal anchor starting at pat[pi] for SIMD skip! */
            uint8_t anchor[64];
            size_t alen = 0;
            size_t scan_pi = pi;
            while (scan_pi < plen && alen < sizeof(anchor)) {
                if (has_esc && scan_pi + esc_len <= plen && memcmp(pat + scan_pi, esc_bytes, esc_len) == 0) {
                    scan_pi += esc_len;
                    if (scan_pi >= plen) break;
                    size_t cl = utf8_char_len(pat + scan_pi, plen - scan_pi);
                    if (alen + cl > sizeof(anchor)) break;
                    if (cl == 1) {
                        anchor[alen++] = ascii_lower(pat[scan_pi]);
                    } else {
                        memcpy(anchor + alen, pat + scan_pi, cl);
                        alen += cl;
                    }
                    scan_pi += cl;
                } else if (pat[scan_pi] == '%' || pat[scan_pi] == '_') {
                    break;
                } else {
                    size_t cl = utf8_char_len(pat + scan_pi, plen - scan_pi);
                    if (alen + cl > sizeof(anchor)) break;
                    if (cl == 1) {
                        anchor[alen++] = ascii_lower(pat[scan_pi]);
                    } else {
                        memcpy(anchor + alen, pat + scan_pi, cl);
                        alen += cl;
                    }
                    scan_pi += cl;
                }
            }

            if (alen == 0) {
                /* Edge case: trailing escape right after '%' */
                return -1;
            }

            /* Optimization: if the anchor reaches the end of pattern, just check suffix! */
            if (scan_pi == plen) {
                if (slen - si < alen) return -1;
                return ascii_ci_eq_lowered(str + slen - alen, anchor, alen) ? 1 : -1;
            }

            /* Linear-time zero-recursion optimization: if the token right after `anchor`
             * is an unescaped '%', the EARLIEST match of `anchor` is strictly optimal —
             * no later match can ever match anything the earliest match didn't cover! */
            if (pat[scan_pi] == '%' &&
                !(has_esc && scan_pi + esc_len <= plen && memcmp(pat + scan_pi, esc_bytes, esc_len) == 0)) {
                ptrdiff_t found = simd_find_ci(str + si, slen - si, anchor, alen);
                if (found < 0) return -1;
                si = si + (size_t)found + alen;
                pi = scan_pi;
                continue;
            }

            /* Use SIMD anchor search to jump straight to candidate positions with LIKE_ABORT cutoff! */
            size_t pos = si;
            while (pos + alen <= slen) {
                ptrdiff_t found = simd_find_ci(str + pos, slen - pos, anchor, alen);
                if (found < 0) return -1;
                size_t match_start = pos + (size_t)found;
                int rc = like_match_ci_depth(pat + scan_pi, plen - scan_pi,
                                             str + match_start + alen, slen - (match_start + alen),
                                             has_esc, esc_bytes, esc_len, depth + 1);
                if (rc != 0) return rc;
                pos = match_start + utf8_char_len(str + match_start, slen - match_start);
            }
            return -1;
        }

        if (pc == '_') {
            if (si >= slen) return -1;
            si += utf8_char_len(str + si, slen - si);
            pi++;
            continue;
        }

        /* Literal char */
        size_t clen = utf8_char_len(pat + pi, plen - pi);
        if (si + clen > slen) return -1;
        if (clen == 1) {
            if (ascii_lower(str[si]) != ascii_lower(pc)) return 0;
        } else {
            if (memcmp(str + si, pat + pi, clen) != 0) return 0;
        }
        pi += clen;
        si += clen;
    }

    return (si == slen) ? 1 : 0;
}

static int like_match_ci(const uint8_t *pat, size_t plen,
                         const uint8_t *str, size_t slen,
                         int has_esc, const uint8_t *esc_bytes, size_t esc_len) {
    return like_match_ci_depth(pat, plen, str, slen, has_esc, esc_bytes, esc_len, 0) == 1 ? 1 : 0;
}

static void rubun_sqlite_like_func(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    if (!g_api) return;
    if (g_api->value_type(argv[0]) == SQLITE_NULL || g_api->value_type(argv[1]) == SQLITE_NULL) {
        g_api->result_null(ctx);
        return;
    }
    int has_esc = 0;
    const uint8_t *esc_bytes = NULL;
    size_t esc_len = 0;
    if (argc == 3) {
        if (g_api->value_type(argv[2]) == SQLITE_NULL) {
            g_api->result_null(ctx);
            return;
        }
        esc_bytes = (const uint8_t *)g_api->value_text(argv[2]);
        int elen = g_api->value_bytes(argv[2]);
        if (!esc_bytes || elen <= 0) {
            g_api->result_error(ctx, "ESCAPE expression must be a single character", -1);
            return;
        }
        size_t cl = utf8_char_len(esc_bytes, (size_t)elen);
        if (cl != (size_t)elen) {
            g_api->result_error(ctx, "ESCAPE expression must be a single character", -1);
            return;
        }
        has_esc = 1;
        esc_len = cl;
    }

    const uint8_t *pat = (const uint8_t *)g_api->value_text(argv[0]);
    int plen = g_api->value_bytes(argv[0]);
    const uint8_t *str = (const uint8_t *)g_api->value_text(argv[1]);
    int slen = g_api->value_bytes(argv[1]);
    if (!pat) { pat = (const uint8_t *)""; plen = 0; }
    if (!str) { str = (const uint8_t *)""; slen = 0; }

    int matched = like_match_ci(pat, (size_t)plen, str, (size_t)slen, has_esc, esc_bytes, esc_len);
    g_api->result_int(ctx, matched);
}

static int rubun_sqlite3_like_conn_init(
    sqlite3 *db,
    char **pzErrMsg,
    const rubun_sqlite3_api_routines *pApi
) {
    (void)pzErrMsg;
    if (!pApi || !pApi->create_function_v2) return 1;
    g_api = pApi;
    int flags = SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS;
    int rc = pApi->create_function_v2(db, "like", 2, flags, NULL, rubun_sqlite_like_func, NULL, NULL, NULL);
    if (rc != SQLITE_OK) return rc;
    return pApi->create_function_v2(db, "like", 3, flags, NULL, rubun_sqlite_like_func, NULL, NULL, NULL);
}

#if defined(_WIN32)
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
int rubun_sqlite3_like_init(
    sqlite3 *db,
    char **pzErrMsg,
    const rubun_sqlite3_api_routines *pApi
) {
    int rc = rubun_sqlite3_like_conn_init(db, pzErrMsg, pApi);
    if (rc != SQLITE_OK) return rc;
    if (!g_auto_registered && pApi && pApi->auto_extension) {
        if (pApi->auto_extension((void (*)(void))rubun_sqlite3_like_conn_init) == SQLITE_OK) {
            g_auto_registered = 1;
            return SQLITE_OK_LOAD_PERMANENTLY;
        }
    }
    return SQLITE_OK;
}

#if defined(_WIN32)
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
int sqlite3_extension_init(
    sqlite3 *db,
    char **pzErrMsg,
    const rubun_sqlite3_api_routines *pApi
) {
    return rubun_sqlite3_like_init(db, pzErrMsg, pApi);
}

#if defined(_WIN32)
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
const void *rubun_sqlite_ext_api(void) {
    return (const void *)g_api;
}
