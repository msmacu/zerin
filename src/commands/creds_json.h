#ifndef CREDS_JSON_H
#define CREDS_JSON_H

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Lightweight JSON builder that appends to a (buf, len, cap) triple.
   All functions return 0 on success, -1 if the buffer would overflow. */

typedef struct {
    char   *buf;
    size_t  len;
    size_t  cap;
} json_buf_t;

static inline int jb_ensure(json_buf_t *j, size_t extra) {
    if (j->len + extra >= j->cap) {
        size_t need = j->len + extra + 1;
        size_t newcap = j->cap * 2;
        if (newcap < need) newcap = need;
        if (newcap > 3 * 1024 * 1024) return -1; /* 3 MB hard cap */
        char *tmp = (char *)realloc(j->buf, newcap);
        if (!tmp) return -1;
        j->buf = tmp;
        j->cap = newcap;
    }
    return 0;
}

static inline int jb_raw(json_buf_t *j, const char *s) {
    size_t slen = strlen(s);
    if (jb_ensure(j, slen) < 0) return -1;
    memcpy(j->buf + j->len, s, slen);
    j->len += slen;
    j->buf[j->len] = '\0';
    return 0;
}

static inline int jb_char(json_buf_t *j, char c) {
    if (jb_ensure(j, 1) < 0) return -1;
    j->buf[j->len++] = c;
    j->buf[j->len] = '\0';
    return 0;
}

/* Write a JSON-escaped string (with surrounding quotes).
   Validates UTF-8: invalid bytes are escaped as \uXXXX to guarantee
   the output is valid UTF-8 JSON (servers reject invalid UTF-8). */
static inline int jb_str(json_buf_t *j, const char *s) {
    if (!s) s = "";
    if (jb_char(j, '"') < 0) return -1;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned char c = *p;
        /* JSON special characters */
        if (c == '"')       { if (jb_raw(j, "\\\"") < 0) return -1; p++; continue; }
        if (c == '\\')      { if (jb_raw(j, "\\\\") < 0) return -1; p++; continue; }
        if (c == '\n')      { if (jb_raw(j, "\\n") < 0)  return -1; p++; continue; }
        if (c == '\r')      { if (jb_raw(j, "\\r") < 0)  return -1; p++; continue; }
        if (c == '\t')      { if (jb_raw(j, "\\t") < 0)  return -1; p++; continue; }
        /* Control characters → \uXXXX */
        if (c < 0x20) {
            char esc[8];
            snprintf(esc, sizeof(esc), "\\u%04x", c);
            if (jb_raw(j, esc) < 0) return -1;
            p++; continue;
        }
        /* ASCII printable (0x20-0x7E) — pass through */
        if (c <= 0x7E) {
            if (jb_char(j, (char)c) < 0) return -1;
            p++; continue;
        }
        /* 0x7F (DEL) — escape */
        if (c == 0x7F) {
            if (jb_raw(j, "\\u007f") < 0) return -1;
            p++; continue;
        }
        /* Bytes >= 0x80: validate UTF-8 sequences.
           Valid: pass through. Invalid: escape as \uXXXX per byte. */
        int seqlen = 0;
        if ((c & 0xE0) == 0xC0)      seqlen = 2;  /* 110xxxxx */
        else if ((c & 0xF0) == 0xE0)  seqlen = 3;  /* 1110xxxx */
        else if ((c & 0xF8) == 0xF0)  seqlen = 4;  /* 11110xxx */

        if (seqlen >= 2) {
            /* Check continuation bytes (10xxxxxx) */
            int valid = 1;
            for (int i = 1; i < seqlen; i++) {
                if ((p[i] & 0xC0) != 0x80) { valid = 0; break; }
            }
            if (valid && p[seqlen - 1] != 0) {
                /* Valid UTF-8 sequence — pass through all bytes */
                for (int i = 0; i < seqlen; i++) {
                    if (jb_char(j, (char)p[i]) < 0) return -1;
                }
                p += seqlen;
                continue;
            }
        }
        /* Invalid UTF-8 byte — escape it */
        char esc[8];
        snprintf(esc, sizeof(esc), "\\u%04x", c);
        if (jb_raw(j, esc) < 0) return -1;
        p++;
    }
    return jb_char(j, '"');
}

/* "key": "value" — adds comma if not first in object */
static inline int jb_kv(json_buf_t *j, const char *key, const char *val) {
    /* Check if last non-whitespace char needs comma */
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    if (jb_str(j, key) < 0) return -1;
    if (jb_char(j, ':') < 0) return -1;
    return jb_str(j, val);
}

/* "key": number */
static inline int jb_kv_int(json_buf_t *j, const char *key, int val) {
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    if (jb_str(j, key) < 0) return -1;
    if (jb_char(j, ':') < 0) return -1;
    char num[32];
    snprintf(num, sizeof(num), "%d", val);
    return jb_raw(j, num);
}

/* "key": true/false */
static inline int jb_kv_bool(json_buf_t *j, const char *key, int val) {
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    if (jb_str(j, key) < 0) return -1;
    if (jb_char(j, ':') < 0) return -1;
    return jb_raw(j, val ? "true" : "false");
}

/* Begin a named array: "key": [ */
static inline int jb_begin_arr(json_buf_t *j, const char *key) {
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    if (jb_str(j, key) < 0) return -1;
    if (jb_char(j, ':') < 0) return -1;
    return jb_char(j, '[');
}

/* Begin a named object: "key": { */
static inline int jb_begin_obj_named(json_buf_t *j, const char *key) {
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    if (jb_str(j, key) < 0) return -1;
    if (jb_char(j, ':') < 0) return -1;
    return jb_char(j, '{');
}

/* Begin anonymous object in array */
static inline int jb_begin_obj(json_buf_t *j) {
    if (j->len > 0) {
        char last = j->buf[j->len - 1];
        if (last != '{' && last != '[' && last != ',')
            if (jb_char(j, ',') < 0) return -1;
    }
    return jb_char(j, '{');
}

static inline int jb_end_obj(json_buf_t *j) { return jb_char(j, '}'); }
static inline int jb_end_arr(json_buf_t *j) { return jb_char(j, ']'); }

/* Initialize a json_buf */
static inline json_buf_t jb_init(size_t initial_cap) {
    json_buf_t j;
    j.cap = initial_cap > 256 ? initial_cap : 256;
    j.buf = (char *)malloc(j.cap);
    j.len = 0;
    if (j.buf) j.buf[0] = '\0';
    return j;
}

/* Add error entry to errors array */
static inline int jb_add_error(json_buf_t *j, const char *source, const char *error) {
    if (jb_begin_obj(j) < 0) return -1;
    if (jb_kv(j, "source", source) < 0) return -1;
    if (jb_kv(j, "error", error) < 0) return -1;
    return jb_end_obj(j);
}

#endif /* CREDS_JSON_H */
