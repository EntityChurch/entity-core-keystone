/* m_pd.h — A HOST STUB, NOT PURE DATA.
 *
 * WHY THIS FILE EXISTS. §1.4's PD-2 gate has no wire-observable surface — §6.8 says so in
 * terms ("the defect is wire-invisible, because both readings produce a well-formed response
 * and differ only in which authority was consulted") — so the ONLY thing that can measure it
 * on this peer is a local test. And the sibling offline KAT next door
 * (test/authz-peers-offline.c) shows the trap that has to be avoided: it MIRRORS
 * `cap_permits` into the test file, so the test cannot fail when the real code changes. A
 * mirrored guard is a guard that certifies the absence of the thing it was written to find.
 *
 * So test/pd2-offline.c `#include`s src/ecodec/ecodec.c VERBATIM and exercises the real
 * static functions and the real [outbound_begin( / [outbound_gate( methods, against the real
 * libentitycore_codec. That needs the few dozen symbols ecodec.c takes from Pd's headers,
 * and only those. `-Itest/pdstub` precedes `-I$(PD_SRC)` on the KAT's compile line ONLY; the
 * [ecodec] external itself is built against the genuine m_pd.h, unchanged.
 *
 * SCOPE, AND WHAT IT CANNOT TELL YOU. These are I/O shims: the message/outlet plumbing, the
 * allocator, the clock, the socket pollfn registry. Every line of protocol LOGIC under test
 * is the peer's own. What the stub does NOT establish is that the graph in src/main.pd wires
 * the rungs together correctly — that is Pd's job and run-s4.sh's. Two things follow and both
 * are deliberate: the outlet shim RECORDS the last (selector, first-atom) pair so the KAT can
 * assert on what a rung emitted rather than on an internal it could have read directly, and
 * the KAT drives the rungs in the order the canvas does, so a reordering on the canvas is a
 * difference the S4 census sees even though this file cannot.
 */
#ifndef EC_PDSTUB_M_PD_H
#define EC_PDSTUB_M_PD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef float t_float;
typedef float t_floatarg;

typedef struct _symbol { char *s_name; struct _symbol *s_next; } t_symbol;
typedef struct _class  { const char *c_name; } t_class;
typedef struct _object { int dummy; } t_object;
typedef struct _outlet { int dummy; } t_outlet;
typedef struct _clock  { void *owner; void (*fn)(void *); } t_clock;

typedef enum { A_NULL = 0, A_FLOAT, A_SYMBOL, A_DEFFLOAT, A_DEFSYM, A_GIMME } t_atomtype;
#define CLASS_DEFAULT 0

typedef struct _atom {
    t_atomtype a_type;
    union { t_float w_float; t_symbol *w_symbol; } a_w;
} t_atom;

#define SETFLOAT(atom, f)  ((atom)->a_type = A_FLOAT,  (atom)->a_w.w_float  = (t_float)(f))
#define SETSYMBOL(atom, s) ((atom)->a_type = A_SYMBOL, (atom)->a_w.w_symbol = (s))

typedef void *(*t_newmethod)(void);
typedef void (*t_method)(void);
typedef void (*t_fdpollfn)(void *, int);

/* ── the interning table. Leaks by construction: a test process is the whole lifetime. ── */
static t_symbol *ec_stub_symtab = NULL;
static t_symbol *gensym(const char *s)
{
    for (t_symbol *p = ec_stub_symtab; p; p = p->s_next)
        if (!strcmp(p->s_name, s)) return p;
    t_symbol *n = (t_symbol *)calloc(1, sizeof *n);
    n->s_name = strdup(s ? s : "");
    n->s_next = ec_stub_symtab;
    ec_stub_symtab = n;
    return n;
}
/* only the two ecodec.c actually names — an unused one would be a "defined but not used"
 * warning, and a stub that has to be muted is a stub that hides the real ones. */
static t_symbol s_list     = { (char *)"list",     NULL };
static t_symbol s_anything = { (char *)"anything", NULL };

/* ── what the last rung emitted. The KAT asserts on these. ───────────────────────────── */
static char   ec_stub_sel[128] = "";     /* selector of the last outlet_anything */
static double ec_stub_val      = -1.0;   /* its first atom, when that atom is a float */
static int    ec_stub_frames   = 0;      /* how many response frames were emitted as lists */
static int    ec_stub_errors   = 0;      /* pd_error calls (a build failure is one) */

static void outlet_anything(t_outlet *o, t_symbol *s, int argc, t_atom *argv)
{
    (void)o;
    snprintf(ec_stub_sel, sizeof ec_stub_sel, "%s", s && s->s_name ? s->s_name : "");
    ec_stub_val = (argc >= 1 && argv && argv[0].a_type == A_FLOAT) ? (double)argv[0].a_w.w_float : -1.0;
}
static void outlet_list(t_outlet *o, t_symbol *s, int argc, t_atom *argv)
{ (void)o; (void)s; (void)argc; (void)argv; ec_stub_frames++; }
static void outlet_float(t_outlet *o, t_float f)  { (void)o; (void)f; }
static void outlet_symbol(t_outlet *o, t_symbol *s) { (void)o; (void)s; }
static t_outlet *outlet_new(t_object *ob, t_symbol *s) { (void)ob; (void)s; return NULL; }

static void *pd_new(t_class *c) { (void)c; return calloc(1, 1024); }
static t_class *class_new(t_symbol *name, t_newmethod nm, t_method fm, size_t sz,
                          int flags, ...)
{ (void)name; (void)nm; (void)fm; (void)sz; (void)flags; return NULL; }
static void class_addmethod(t_class *c, t_method fn, t_symbol *sel, ...)
{ (void)c; (void)fn; (void)sel; }

static void pd_error(const void *ob, const char *fmt, ...)
{ (void)ob; (void)fmt; ec_stub_errors++; }
static void post(const char *fmt, ...) { (void)fmt; }

static void *getbytes(size_t n)              { return calloc(1, n ? n : 1); }
static void  freebytes(void *p, size_t n)    { (void)n; free(p); }

static t_clock *clock_new(void *owner, t_method fn)
{ (void)owner; (void)fn; return NULL; }
static void clock_delay(t_clock *c, double ms) { (void)c; (void)ms; }

#endif /* EC_PDSTUB_M_PD_H */
