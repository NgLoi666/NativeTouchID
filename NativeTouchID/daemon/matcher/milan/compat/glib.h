//
// glib.h
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_MILAN_COMPAT_GLIB_H
#define NTID_MILAN_COMPAT_GLIB_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef char gchar;
typedef unsigned char guchar;
typedef int gint;
typedef unsigned int guint;
typedef int8_t gint8;
typedef uint8_t guint8;
typedef int16_t gint16;
typedef uint16_t guint16;
typedef int32_t gint32;
typedef uint32_t guint32;
typedef int64_t gint64;
typedef uint64_t guint64;
typedef size_t gsize;
typedef ptrdiff_t gssize;
typedef int gboolean;
typedef void *gpointer;
typedef const void *gconstpointer;
typedef uint32_t GQuark;
typedef void (*GDestroyNotify)(gpointer data);

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif

#define G_MAXUINT UINT_MAX
#define G_MAXSIZE SIZE_MAX
#define G_N_ELEMENTS(arr) (sizeof(arr) / sizeof((arr)[0]))
#define G_STATIC_ASSERT(expr) _Static_assert((expr), #expr)
#define G_STRUCT_OFFSET(struct_type, member) offsetof(struct_type, member)
#define G_ALIGNOF(type) _Alignof(type)
#define GUINT32_TO_LE(val) ((guint32)(val))

static inline gpointer g_malloc(gsize n) { return malloc(n ? n : 1U); }

static inline gpointer g_malloc0(gsize n) { return calloc(1U, n ? n : 1U); }

static inline gpointer g_try_malloc(gsize n) { return malloc(n ? n : 1U); }

static inline gpointer g_try_malloc0(gsize n) { return calloc(1U, n ? n : 1U); }

static inline void g_free(gpointer p) { free(p); }

#define g_new(type, n) ((type *)g_malloc(((size_t)(n) ? (size_t)(n) : 1U) * sizeof(type)))
#define g_new0(type, n) ((type *)g_malloc0(((size_t)(n) ? (size_t)(n) : 1U) * sizeof(type)))
#define g_try_new0(type, n) ((type *)g_try_malloc0(((size_t)(n) ? (size_t)(n) : 1U) * sizeof(type)))

static inline gpointer g_memdup2(gconstpointer mem, gsize byte_size) {
    if (!mem || byte_size == 0)
        return NULL;
    gpointer copy = malloc(byte_size);
    if (copy)
        memcpy(copy, mem, byte_size);
    return copy;
}

static inline int g_strcmp0(const char *s1, const char *s2) {
    if (!s1)
        return s2 ? -1 : 0;
    if (!s2)
        return 1;
    return strcmp(s1, s2);
}

static inline gsize g_strlcpy(gchar *dst, const gchar *src, gsize dst_size) {
    return strlcpy(dst, src ? src : "", dst_size);
}

#define g_steal_pointer(pp)                                                                                            \
    ({                                                                                                                 \
        __typeof__(*(pp)) _p = *(pp);                                                                                  \
        *(pp) = NULL;                                                                                                  \
        _p;                                                                                                            \
    })

#define g_clear_pointer(pp, destroy)                                                                                   \
    do {                                                                                                               \
        __typeof__(*(pp)) *_pp = (pp);                                                                                 \
        __typeof__(*(pp)) _p = *_pp;                                                                                   \
        if (_p) {                                                                                                      \
            *_pp = NULL;                                                                                               \
            (destroy)(_p);                                                                                             \
        }                                                                                                              \
    } while (0)

#define g_return_if_fail(expr)                                                                                         \
    do {                                                                                                               \
        if (!(expr))                                                                                                   \
            return;                                                                                                    \
    } while (0)
#define g_return_val_if_fail(expr, val)                                                                                \
    do {                                                                                                               \
        if (!(expr))                                                                                                   \
            return (val);                                                                                              \
    } while (0)

static inline void ntid_g_autofree_cleanup(void *pp) { free(*(void **)pp); }

#define g_autofree __attribute__((cleanup(ntid_g_autofree_cleanup)))

#define G_DEFINE_AUTOPTR_CLEANUP_FUNC(TypeName, func)                                                                  \
    static inline void ntid_g_autoptr_cleanup_##TypeName(TypeName **pp) {                                              \
        if (*pp)                                                                                                       \
            func(*pp);                                                                                                 \
    }

#define g_autoptr(TypeName) __attribute__((cleanup(ntid_g_autoptr_cleanup_##TypeName))) TypeName *

#define G_DEFINE_QUARK(QN, q_n)                                                                                        \
    GQuark q_n##_quark(void) { return 1U; }

typedef struct _GError {
    GQuark domain;
    gint code;
    gchar *message;
} GError;

static inline GError *g_error_new_literal(GQuark domain, gint code, const gchar *message) {
    GError *e = (GError *)calloc(1U, sizeof(GError));
    if (!e)
        return NULL;
    e->domain = domain;
    e->code = code;
    e->message = message ? strdup(message) : NULL;
    return e;
}

static inline void g_error_free(GError *err) {
    if (!err)
        return;
    free(err->message);
    free(err);
}

static inline void g_clear_error(GError **err) {
    if (err && *err) {
        g_error_free(*err);
        *err = NULL;
    }
}

static inline void g_set_error_literal(GError **err, GQuark domain, gint code, const gchar *message) {
    if (!err)
        return;
    if (*err)
        g_error_free(*err);
    *err = g_error_new_literal(domain, code, message);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GError, g_error_free)

typedef struct _GBytes {
    uint8_t *data;
    gsize size;
    int refcount;
} GBytes;

static inline GBytes *g_bytes_new_take(gpointer data, gsize size) {
    GBytes *b = (GBytes *)calloc(1U, sizeof(GBytes));
    if (!b) {
        free(data);
        return NULL;
    }
    b->data = (uint8_t *)data;
    b->size = size;
    b->refcount = 1;
    return b;
}

static inline GBytes *g_bytes_new(gconstpointer data, gsize size) {
    uint8_t *copy = NULL;
    if (size > 0) {
        copy = (uint8_t *)malloc(size);
        if (!copy)
            return NULL;
        if (data)
            memcpy(copy, data, size);
    }
    return g_bytes_new_take(copy, size);
}

static inline GBytes *g_bytes_ref(GBytes *b) {
    if (b)
        __atomic_add_fetch(&b->refcount, 1, __ATOMIC_RELAXED);
    return b;
}

static inline void g_bytes_unref(GBytes *b) {
    if (!b)
        return;
    if (__atomic_sub_fetch(&b->refcount, 1, __ATOMIC_ACQ_REL) <= 0) {
        free(b->data);
        free(b);
    }
}

static inline gconstpointer g_bytes_get_data(GBytes *b, gsize *size) {
    if (size)
        *size = b ? b->size : 0;
    return b ? b->data : NULL;
}

static inline gsize g_bytes_get_size(GBytes *b) { return b ? b->size : 0; }

static inline gboolean g_bytes_equal(gconstpointer a, gconstpointer b) {
    const GBytes *ba = (const GBytes *)a;
    const GBytes *bb = (const GBytes *)b;
    if (ba == bb)
        return TRUE;
    if (!ba || !bb || ba->size != bb->size)
        return FALSE;
    return ba->size == 0 || memcmp(ba->data, bb->data, ba->size) == 0;
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GBytes, g_bytes_unref)

typedef struct _GPtrArray {
    gpointer *pdata;
    guint len;
    guint cap;
    GDestroyNotify free_func;
} GPtrArray;

static inline GPtrArray *g_ptr_array_new_with_free_func(GDestroyNotify free_func) {
    GPtrArray *a = (GPtrArray *)calloc(1U, sizeof(GPtrArray));
    if (a)
        a->free_func = free_func;
    return a;
}

static inline void g_ptr_array_add(GPtrArray *a, gpointer data) {
    if (!a)
        return;
    if (a->len >= a->cap) {
        guint next = a->cap ? a->cap * 2U : 8U;
        gpointer *np = (gpointer *)realloc(a->pdata, next * sizeof(gpointer));
        if (!np)
            return;
        a->pdata = np;
        a->cap = next;
    }
    a->pdata[a->len++] = data;
}

static inline void g_ptr_array_unref(GPtrArray *a) {
    if (!a)
        return;
    if (a->free_func) {
        for (guint i = 0; i < a->len; i++) {
            if (a->pdata[i])
                a->free_func(a->pdata[i]);
        }
    }
    free(a->pdata);
    free(a);
}

#define g_ptr_array_index(a, i) ((a)->pdata[(i)])

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GPtrArray, g_ptr_array_unref)

typedef struct _GVariant GVariant;
typedef const char GVariantType;

#define G_VARIANT_TYPE(s) (s)
#define G_VARIANT_TYPE_BYTE "y"

static inline GVariant *g_variant_new_fixed_array(const GVariantType *t, gconstpointer e, gsize n, gsize s) {
    (void)t;
    (void)e;
    (void)n;
    (void)s;
    return NULL;
}

static inline GVariant *g_variant_new(const gchar *fmt, ...) {
    (void)fmt;
    return NULL;
}

static inline GVariant *g_variant_ref_sink(GVariant *v) { return v; }

static inline void g_variant_unref(GVariant *v) { (void)v; }

static inline gboolean g_variant_is_of_type(GVariant *v, const GVariantType *t) {
    (void)v;
    (void)t;
    return FALSE;
}

static inline void g_variant_get_child(GVariant *v, gsize i, const gchar *f, ...) {
    (void)v;
    (void)i;
    (void)f;
}

static inline gboolean g_variant_is_normal_form(GVariant *v) {
    (void)v;
    return FALSE;
}

static inline void g_variant_get(GVariant *v, const gchar *f, ...) {
    (void)v;
    (void)f;
}

static inline gsize g_variant_get_size(GVariant *v) {
    (void)v;
    return 0;
}

static inline GBytes *g_variant_get_data_as_bytes(GVariant *v) {
    (void)v;
    return NULL;
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GVariant, g_variant_unref)

#ifdef __cplusplus
}
#endif

#endif
