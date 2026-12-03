/* Copyright (C) 2026 The suricata-ml authors
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

/**
 * \file
 *
 * ml-detect: in-engine behavioural detection.
 *
 *  fast path   capture -> flow -> app-layer -> detect (rules + ml.score) -> EVE
 *  ML path     EVE hook on every flow record (logged by the flow manager/recycler
 *              threads, i.e. off the packet path once a flow ends or times out):
 *                77 features read from the record Suricata is about to write
 *                -> gradient boosted trees compiled to C (ml_model.c)
 *                -> "ml" object added to the flow record (score, label)
 *                -> host verdict table -> ml.score keyword on later packets
 *
 * App-layer metadata (dns/tls/http) and "a real signature already caught this
 * flow" are collected from the same EVE hook into per-flow storage.
 *
 * The features are computed from the EVE record (not from the Flow struct) on
 * purpose: they must match the training pipeline bit for bit, and the training
 * pipeline only ever saw EVE records.
 */

#include "suricata-common.h"
#include "suricata-plugin.h"

#include "conf.h"
#include "decode.h"
#include "detect.h"
#include "detect-engine-helper.h"
#include "detect-parse.h"
#include "flow.h"
#include "flow-callbacks.h"
#include "flow-storage.h"
#include "output-eve.h"
#include "util-debug.h"
#include "util-time.h"

#include <arpa/inet.h>
#include <jansson.h>
#include <math.h>
#include <pthread.h>
#include <time.h>

#include "ml_model.h"
#include "ml-behav.h"

#define ML_MODEL_NAME "own-gbdt-eve-v2"

/* sids of the rules shipped with this plugin: their alerts are not "a signature
 * caught this flow" */
#define OUR_SID_MIN 9000000
#define OUR_SID_MAX 9000099

/* engine event rules (decoder/stream events): not real detections by default */
#define ENGINE_SID_MIN 2200000
#define ENGINE_SID_MAX 2299999

/* ------------------------------------------------------------------ config */
static struct {
    bool enabled;
    double alert_thr, event_thr; /* tier 1 / tier 2 */
    double host_ttl;             /* seconds a host verdict stays visible to ml.score */
    double window;               /* host-context window (the model was trained with 60 s) */
    intmax_t sig_max_severity;
    bool engine_events_count;
    intmax_t max_hosts;       /* host-context table size */
    intmax_t max_score_hosts; /* host verdict table size */
} cfg = {
    .enabled = true,
    .alert_thr = ML_MODEL_TIER_ALERT,
    .event_thr = ML_MODEL_TIER_EVENT,
    .host_ttl = 300.0,
    .window = 60.0,
    .sig_max_severity = 2,
    .engine_events_count = false,
    .max_hosts = 50000,
    .max_score_hosts = 100000,
};

static SCFlowStorageId flow_storage_id = { .id = -1 };
static uint16_t ml_score_kw_id = UINT16_MAX;
static uint16_t ml_detector_kw_id = UINT16_MAX;

/* ------------------------------------------------------------- tiny hash map
 * Keys: 17 bytes (family byte + 16 address bytes, or 0xff + port). Chained. */
typedef struct {
    uint8_t b[17];
} Key;

typedef struct HEnt_ {
    struct HEnt_ *next;
    Key k;
    int64_t cnt; /* counters */
    void *val;   /* host window */
    /* host verdict table only */
    float score;
    double score_t;             /* last model verdict */
    double det_t[ML_DET_COUNT]; /* last hit of each behavioural detector */
    double t;                   /* last update of any kind (LRU / expiry) */
    struct HEnt_ *lru_prev, *lru_next;
} HEnt;

typedef struct {
    HEnt **b;
    size_t nb, n;
} HMap;

static uint64_t KeyHash(const Key *k)
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < 17; i++) {
        h ^= k->b[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static HEnt *HGet(const HMap *m, const Key *k)
{
    if (m->nb == 0)
        return NULL;
    for (HEnt *e = m->b[KeyHash(k) & (m->nb - 1)]; e; e = e->next)
        if (memcmp(e->k.b, k->b, 17) == 0)
            return e;
    return NULL;
}

/** \brief get or insert; *created tells which (may be NULL) */
static HEnt *HPut(HMap *m, const Key *k, bool *created)
{
    if (created)
        *created = false;
    HEnt *e = HGet(m, k);
    if (e)
        return e;
    if (m->n >= m->nb) { /* grow (power of two) */
        size_t nb = m->nb ? m->nb * 2 : 16;
        HEnt **b = SCCalloc(nb, sizeof(*b));
        if (b == NULL)
            return NULL;
        for (size_t i = 0; i < m->nb; i++) {
            for (HEnt *x = m->b[i], *nx; x; x = nx) {
                nx = x->next;
                size_t j = KeyHash(&x->k) & (nb - 1);
                x->next = b[j];
                b[j] = x;
            }
        }
        SCFree(m->b);
        m->b = b;
        m->nb = nb;
    }
    e = SCCalloc(1, sizeof(*e));
    if (e == NULL)
        return NULL;
    e->k = *k;
    size_t j = KeyHash(k) & (m->nb - 1);
    e->next = m->b[j];
    m->b[j] = e;
    m->n++;
    if (created)
        *created = true;
    return e;
}

/** \brief unlink an entry from its bucket without freeing it */
static HEnt *HUnlink(HMap *m, const Key *k)
{
    if (m->nb == 0)
        return NULL;
    for (HEnt **pp = &m->b[KeyHash(k) & (m->nb - 1)]; *pp; pp = &(*pp)->next) {
        if (memcmp((*pp)->k.b, k->b, 17) == 0) {
            HEnt *e = *pp;
            *pp = e->next;
            m->n--;
            return e;
        }
    }
    return NULL;
}

static void HDel(HMap *m, const Key *k)
{
    SCFree(HUnlink(m, k));
}

static void HClear(HMap *m)
{
    for (size_t i = 0; i < m->nb; i++)
        for (HEnt *x = m->b[i], *nx; x; x = nx) {
            nx = x->next;
            SCFree(x);
        }
    SCFree(m->b);
    m->b = NULL;
    m->nb = m->n = 0;
}

static void KeyFromIpStr(const char *s, Key *k)
{
    memset(k, 0, sizeof(*k));
    if (inet_pton(AF_INET, s, k->b + 1) == 1) {
        k->b[0] = 4;
    } else if (inet_pton(AF_INET6, s, k->b + 1) == 1) {
        k->b[0] = 6;
    } else { /* not an address (e.g. missing): keep it distinct but deterministic */
        k->b[0] = 0;
        strlcpy((char *)k->b + 1, s, 16);
    }
}

static void KeyFromAddr(const Address *a, Key *k)
{
    memset(k, 0, sizeof(*k));
    if (a->family == AF_INET) {
        k->b[0] = 4;
        memcpy(k->b + 1, &a->address.address_un_data32[0], 4);
    } else if (a->family == AF_INET6) {
        k->b[0] = 6;
        memcpy(k->b + 1, a->address.address_un_data8, 16);
    }
}

static void KeyFromPort(int port, Key *k)
{
    memset(k, 0, sizeof(*k));
    k->b[0] = 0xff;
    memcpy(k->b + 1, &port, sizeof(port));
}

/* --------------------------------------------------- host context (60 s)
 * Port of the training pipeline's HostContext: arrival-ordered deque per source
 * host, running counters, eviction from the front while older than the window,
 * and first-inserted host evicted when the table is full. */
typedef struct {
    double t;
    Key dst;
    int dport;
    int failed;
} WEnt;

typedef struct HostWin_ {
    WEnt *q;
    size_t cap, head, len;
    HMap ports, dsts;
    int64_t failed;
    Key key;
    struct HostWin_ *older, *newer; /* insertion order */
} HostWin;

static pthread_mutex_t ctx_lock = PTHREAD_MUTEX_INITIALIZER;
static HMap hosts;
static HostWin *oldest, *newest;

static void HostWinFree(HostWin *hw)
{
    HClear(&hw->ports);
    HClear(&hw->dsts);
    SCFree(hw->q);
    SCFree(hw);
}

static void CounterAdd(HMap *m, const Key *k, int d)
{
    HEnt *e = HPut(m, k, NULL);
    if (e == NULL)
        return;
    e->cnt += d;
    if (e->cnt == 0)
        HDel(m, k);
}

static void HostContextUpdate(
        const char *src, const char *dst, int dport, int failed, double t, float out[5])
{
    Key sk, dk, pk;
    KeyFromIpStr(src, &sk);
    KeyFromIpStr(dst, &dk);
    KeyFromPort(dport, &pk);

    pthread_mutex_lock(&ctx_lock);
    HEnt *he = HGet(&hosts, &sk);
    HostWin *hw = he ? he->val : NULL;
    if (hw == NULL) {
        if ((intmax_t)hosts.n >= cfg.max_hosts && oldest) {
            HostWin *ev = oldest;
            oldest = ev->newer;
            if (oldest)
                oldest->older = NULL;
            else
                newest = NULL;
            HDel(&hosts, &ev->key);
            HostWinFree(ev);
        }
        hw = SCCalloc(1, sizeof(*hw));
        he = hw ? HPut(&hosts, &sk, NULL) : NULL;
        if (he == NULL) {
            SCFree(hw);
            pthread_mutex_unlock(&ctx_lock);
            memset(out, 0, 5 * sizeof(float));
            return;
        }
        hw->key = sk;
        he->val = hw;
        hw->older = newest;
        if (newest)
            newest->newer = hw;
        newest = hw;
        if (!oldest)
            oldest = hw;
    }
    if (hw->len == hw->cap) { /* grow ring */
        size_t nc = hw->cap ? hw->cap * 2 : 8;
        WEnt *nq = SCMalloc(nc * sizeof(*nq));
        if (nq == NULL) {
            pthread_mutex_unlock(&ctx_lock);
            memset(out, 0, 5 * sizeof(float));
            return;
        }
        for (size_t i = 0; i < hw->len; i++)
            nq[i] = hw->q[(hw->head + i) % hw->cap];
        SCFree(hw->q);
        hw->q = nq;
        hw->cap = nc;
        hw->head = 0;
    }
    WEnt *w = &hw->q[(hw->head + hw->len) % hw->cap];
    w->t = t;
    w->dst = dk;
    w->dport = dport;
    w->failed = failed;
    hw->len++;
    CounterAdd(&hw->ports, &pk, 1);
    CounterAdd(&hw->dsts, &dk, 1);
    hw->failed += failed;
    while (hw->len && t - hw->q[hw->head].t > cfg.window) {
        WEnt *o = &hw->q[hw->head];
        Key opk;
        KeyFromPort(o->dport, &opk);
        CounterAdd(&hw->ports, &opk, -1);
        CounterAdd(&hw->dsts, &o->dst, -1);
        hw->failed -= o->failed;
        hw->head = (hw->head + 1) % hw->cap;
        hw->len--;
    }
    const double n = (double)hw->len;
    const HEnt *pe = HGet(&hw->dsts, &dk);
    out[0] = (float)n;
    out[1] = (float)hw->ports.n;
    out[2] = (float)hw->dsts.n;
    out[3] = n > 0 ? (float)((double)hw->failed / n) : 0.0f;
    out[4] = (float)(pe ? pe->cnt : 0);
    pthread_mutex_unlock(&ctx_lock);
}

/* ---------------------------------------------- host verdicts for ml.score
 * Bounded: at most cfg.max_score_hosts entries, kept in least-recently-updated
 * order. Expired entries are dropped from the cold end on every insert, and if
 * the table is still full the least recently updated host is evicted. Every
 * operation is O(1) amortised, so a flood of spoofed sources cannot grow memory
 * or turn inserts into full-table sweeps. */
static pthread_rwlock_t score_lock = PTHREAD_RWLOCK_INITIALIZER;
static HMap scores;
static HEnt *score_cold, *score_hot; /* LRU list: cold = least recently updated */

static void ScoreLruUnlink(HEnt *e)
{
    if (e->lru_prev)
        e->lru_prev->lru_next = e->lru_next;
    else
        score_cold = e->lru_next;
    if (e->lru_next)
        e->lru_next->lru_prev = e->lru_prev;
    else
        score_hot = e->lru_prev;
    e->lru_prev = e->lru_next = NULL;
}

static void ScoreLruPushHot(HEnt *e)
{
    e->lru_prev = score_hot;
    e->lru_next = NULL;
    if (score_hot)
        score_hot->lru_next = e;
    score_hot = e;
    if (score_cold == NULL)
        score_cold = e;
}

static void ScoreEvict(HEnt *e)
{
    ScoreLruUnlink(e);
    SCFree(HUnlink(&scores, &e->k));
}

#define NEVER (-1e300)

/**
 * \brief record a host verdict
 * \param score model score, or < 0 for none
 * \param det behavioural detector that fired (ML_DET_*), or -1 for none
 */
static void HostVerdictSetKey(const Key *kp, double t, float score, int det)
{
    const Key k = *kp;
    pthread_rwlock_wrlock(&score_lock);
    HEnt *e = HGet(&scores, &k);
    if (e == NULL) {
        /* drop expired entries from the cold end */
        while (score_cold && t - score_cold->t > cfg.host_ttl)
            ScoreEvict(score_cold);
        /* still full: evict the least recently updated host */
        while (score_cold && (intmax_t)scores.n >= cfg.max_score_hosts)
            ScoreEvict(score_cold);
        e = HPut(&scores, &k, NULL);
        if (e == NULL) {
            pthread_rwlock_unlock(&score_lock);
            return;
        }
        e->score = 0.0f;
        e->score_t = NEVER;
        for (int i = 0; i < ML_DET_COUNT; i++)
            e->det_t[i] = NEVER;
        e->t = t;
    } else {
        ScoreLruUnlink(e);
        if (t > e->t)
            e->t = t;
    }
    if (score >= 0) {
        /* max over the TTL window: one benign-looking flow does not clear a scanner */
        if (t - e->score_t > cfg.host_ttl || score > e->score)
            e->score = score;
        if (t > e->score_t)
            e->score_t = t;
    }
    if (det >= 0 && det < ML_DET_COUNT && t > e->det_t[det])
        e->det_t[det] = t;
    ScoreLruPushHot(e);
    pthread_rwlock_unlock(&score_lock);
}

static void HostVerdictSet(const char *ip, double t, float score, int det)
{
    Key k;
    KeyFromIpStr(ip, &k);
    HostVerdictSetKey(&k, t, score, det);
}

static float HostScoreGet(const Key *k, double now)
{
    float s = 0.0f;
    pthread_rwlock_rdlock(&score_lock);
    const HEnt *e = HGet(&scores, k);
    if (e && now - e->score_t <= cfg.host_ttl)
        s = e->score;
    pthread_rwlock_unlock(&score_lock);
    return s;
}

/** \brief bit mask of the detectors that fired for this host within host-ttl */
static int HostDetectorsGet(const Key *k, double now)
{
    int mask = 0;
    pthread_rwlock_rdlock(&score_lock);
    const HEnt *e = HGet(&scores, k);
    if (e) {
        for (int i = 0; i < ML_DET_COUNT; i++)
            if (now - e->det_t[i] <= cfg.host_ttl)
                mask |= 1 << i;
    }
    pthread_rwlock_unlock(&score_lock);
    return mask;
}

/* -------------------------------------------------------- per-flow storage */
typedef struct {
    bool sig;
    char *dns_q;
    int dns_nx;
    char *sni;
    int tls;
    char *url;
    char *ua;
    int64_t status;
    bool beacon; /* the beacon detector fired when this flow started */
    MlBeaconHit bh;
} MlFlow;

static void MlFlowFree(void *ptr)
{
    MlFlow *m = ptr;
    if (m == NULL)
        return;
    SCFree(m->dns_q);
    SCFree(m->sni);
    SCFree(m->url);
    SCFree(m->ua);
    SCFree(m);
}

static MlFlow *MlFlowGet(Flow *f, bool create)
{
    MlFlow *m = SCFlowGetStorageById(f, flow_storage_id);
    if (m == NULL && create) {
        m = SCCalloc(1, sizeof(*m));
        if (m)
            SCFlowSetStorageById(f, flow_storage_id, m);
    }
    return m;
}

static void SetStr(char **dst, const char *s)
{
    SCFree(*dst);
    *dst = s ? SCStrdup(s) : NULL;
}

/* ----------------------------------------------------------- json helpers */
static const char *JStr(const json_t *o, const char *k, const char *def)
{
    const json_t *v = o ? json_object_get(o, k) : NULL;
    return json_is_string(v) ? json_string_value(v) : def;
}

static double JNum(const json_t *o, const char *k, double def)
{
    const json_t *v = o ? json_object_get(o, k) : NULL;
    return json_is_number(v) ? json_number_value(v) : def;
}

/* truthiness of a string as in the training pipeline: non-empty */
static bool Truthy(const char *s)
{
    return s && *s;
}

/* EVE timestamp "%Y-%m-%dT%H:%M:%S.%f%z" -> epoch seconds */
static bool ParseTs(const char *s, double *out)
{
    int Y, M, D, h, m, sec, us, oh, om;
    char sign;
    if (s == NULL || sscanf(s, "%4d-%2d-%2dT%2d:%2d:%2d.%6d%c%2d%2d", &Y, &M, &D, &h, &m, &sec, &us,
                             &sign, &oh, &om) != 10)
        return false;
    struct tm tm = { 0 };
    tm.tm_year = Y - 1900;
    tm.tm_mon = M - 1;
    tm.tm_mday = D;
    tm.tm_hour = h;
    tm.tm_min = m;
    tm.tm_sec = sec;
    int64_t t = (int64_t)timegm(&tm) - (sign == '-' ? -1 : 1) * (int64_t)(oh * 3600 + om * 60);
    *out = (double)(t * 1000000LL + us) / 1e6;
    return true;
}

#define MAX_CODEPOINTS 4096

/* UTF-8 -> code points (string length and entropy are computed over code points) */
static size_t Utf8Decode(const char *s, uint32_t *cp, size_t max)
{
    size_t n = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p && n < max) {
        uint32_t c = *p++;
        int extra = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : 0;
        if (extra)
            c &= (0x3f >> extra);
        while (extra-- && (*p & 0xc0) == 0x80)
            c = (c << 6) | (*p++ & 0x3f);
        cp[n++] = c;
    }
    return n;
}

static __thread uint32_t tl_cp[MAX_CODEPOINTS];

static double StrLen(const char *s)
{
    return s ? (double)Utf8Decode(s, tl_cp, MAX_CODEPOINTS) : 0.0;
}

double MlStrLen(const char *s)
{
    return StrLen(s);
}

/* Shannon entropy over code points, summed in first-occurrence order (bit-exact
 * with the training pipeline).
 *
 * The strings are attacker-controlled (DNS names, TLS SNI, ...), so distinct
 * code points are looked up in a hash table, not by scanning the ones seen so
 * far: a linear scan is quadratic, about 23 ms for 4096 distinct code points.
 * The table is open addressing, at most half full; slots are marked with a
 * per-call generation so that it never needs clearing. */
#define ENT_HSIZE 8192 /* power of two, >= 2 * MAX_CODEPOINTS */
static double Entropy(const char *s)
{
    static __thread uint32_t cnt[MAX_CODEPOINTS];
    static __thread uint32_t h_cp[ENT_HSIZE], h_gen[ENT_HSIZE], h_idx[ENT_HSIZE];
    static __thread uint32_t gen;
    if (!Truthy(s))
        return 0.0;
    if (++gen == 0) { /* wrapped: old marks could look current */
        memset(h_gen, 0, sizeof(h_gen));
        gen = 1;
    }
    size_t n = Utf8Decode(s, tl_cp, MAX_CODEPOINTS), nu = 0;
    for (size_t i = 0; i < n; i++) {
        const uint32_t c = tl_cp[i];
        uint32_t h = (c * 2654435761u) & (ENT_HSIZE - 1);
        while (h_gen[h] == gen && h_cp[h] != c)
            h = (h + 1) & (ENT_HSIZE - 1);
        if (h_gen[h] != gen) { /* first occurrence */
            h_gen[h] = gen;
            h_cp[h] = c;
            h_idx[h] = (uint32_t)nu;
            cnt[nu++] = 0;
        }
        cnt[h_idx[h]]++;
    }
    double sum = 0.0;
    for (size_t j = 0; j < nu; j++) {
        double pk = (double)cnt[j] / (double)n;
        sum += pk * log2(pk);
    }
    return -sum;
}

double MlEntropy(const char *s)
{
    return Entropy(s);
}

/* ------------------------------------------------------------- features */
static const char *APP_PROTOS[] = { "none", "failed", "http", "tls", "dns", "ssh", "ftp", "smtp",
    "smb", "dcerpc", "krb5", "ntp", "dhcp", "snmp", "rdp", "sip", "quic", "http2", "mqtt" };
static const char *TCP_STATES[] = { "none", "new", "syn_sent", "syn_recv", "established",
    "fin_wait1", "fin_wait2", "time_wait", "last_ack", "close_wait", "closing", "closed" };
static const int FLAG_BITS[] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20 };

#define NAPP   (int)(sizeof(APP_PROTOS) / sizeof(APP_PROTOS[0]))
#define NSTATE (int)(sizeof(TCP_STATES) / sizeof(TCP_STATES[0]))

/**
 * \brief Build the feature vector of a flow record and feed the host context.
 *
 * \param end_out flow end time (epoch seconds), used as the host verdict time
 * \retval true if x holds a complete feature vector
 */
static bool EveVector(
        const json_t *ev, const MlFlow *meta, float x[ML_MODEL_NFEATURES], double *end_out)
{
    const json_t *f = json_object_get(ev, "flow");
    if (!json_is_object(f))
        return false;
    const char *proto = JStr(ev, "proto", "");
    const char *app = JStr(ev, "app_proto", NULL);
    if (!Truthy(app))
        app = "none";
    int ai = 0;
    for (int i = 0; i < NAPP; i++)
        if (strcmp(app, APP_PROTOS[i]) == 0)
            ai = i;
    double start, end;
    if (!ParseTs(JStr(f, "start", NULL), &start) || !ParseTs(JStr(f, "end", NULL), &end))
        return false;
    double dur = end - start;
    if (dur < 1e-6)
        dur = 1e-6;
    const double pts = JNum(f, "pkts_toserver", 0), ptc = JNum(f, "pkts_toclient", 0);
    const double bts = JNum(f, "bytes_toserver", 0), btc = JNum(f, "bytes_toclient", 0);
    const int dport = (int)JNum(ev, "dest_port", 0), sport = (int)JNum(ev, "src_port", 0);
    const json_t *tcp = json_object_get(ev, "tcp");
    const long fts = strtol(JStr(tcp, "tcp_flags_ts", "0"), NULL, 16);
    const long ftc = strtol(JStr(tcp, "tcp_flags_tc", "0"), NULL, 16);
    const char *state = JStr(tcp, "state", "none");
    const char *q = meta && meta->dns_q ? meta->dns_q : "";
    const char *sni = meta && meta->sni ? meta->sni : "";
    const bool is_tcp = strcmp(proto, "TCP") == 0;
    const int failed = ptc == 0 || (is_tcp && (ftc & 0x04) && btc == 0);

    double v[ML_MODEL_NFEATURES];
    int i = 0;
    v[i++] = is_tcp;
    v[i++] = strcmp(proto, "UDP") == 0;
    v[i++] = strncmp(proto, "ICMP", 4) == 0;
    v[i++] = dport;
    v[i++] = dport < 1024;
    v[i++] = sport < 1024;
    for (int a = 0; a < NAPP; a++)
        v[i++] = a == ai;
    v[i++] = pts;
    v[i++] = ptc;
    v[i++] = bts;
    v[i++] = btc;
    v[i++] = dur;
    v[i++] = log1p((bts + btc) / dur);
    v[i++] = log1p((pts + ptc) / dur);
    v[i++] = pts ? bts / pts : 0;
    v[i++] = ptc ? btc / ptc : 0;
    v[i++] = btc / (bts + 1);
    v[i++] = ptc / (pts + 1);
    v[i++] = JNum(f, "tx_cnt", 0);
    v[i++] = JNum(f, "age", 0);
    for (int b = 0; b < 6; b++)
        v[i++] = (fts & FLAG_BITS[b]) != 0;
    for (int b = 0; b < 6; b++)
        v[i++] = (ftc & FLAG_BITS[b]) != 0;
    for (int s = 0; s < NSTATE; s++)
        v[i++] = strcmp(state, TCP_STATES[s]) == 0;
    int dots = 0;
    for (const char *c = q; *c; c++)
        dots += *c == '.';
    v[i++] = StrLen(q);
    v[i++] = Entropy(q);
    v[i++] = *q ? dots + 1 : 0;
    v[i++] = meta ? meta->dns_nx : 0;
    v[i++] = StrLen(sni);
    v[i++] = Entropy(sni);
    v[i++] = (meta && meta->tls && !*sni) ? 1 : 0;
    v[i++] = StrLen(meta ? meta->url : NULL);
    v[i++] = meta ? (double)meta->status : 0;
    v[i++] = StrLen(meta ? meta->ua : NULL);
    for (int k = 0; k < i; k++)
        x[k] = (float)v[k];
    HostContextUpdate(JStr(ev, "src_ip", ""), JStr(ev, "dest_ip", ""), dport, failed, start, x + i);
    *end_out = end;
    return i + 5 == ML_MODEL_NFEATURES;
}

/* ------------------------------------------------------------ EVE handlers */
static void OnAlert(const json_t *ev, Flow *f, SCJsonBuilder *jb)
{
    const json_t *al = json_object_get(ev, "alert");
    const double sid = JNum(al, "signature_id", 0), sev = JNum(al, "severity", 3);
    const bool ours = sid >= OUR_SID_MIN && sid <= OUR_SID_MAX;
    const bool engine = sid >= ENGINE_SID_MIN && sid <= ENGINE_SID_MAX && !cfg.engine_events_count;
    if (f && !ours && !engine && sev <= cfg.sig_max_severity) {
        MlFlow *m = MlFlowGet(f, true);
        if (m)
            m->sig = true; /* the signature path caught this flow: ML stays quiet on it */
    }
    /* enrichment for triage: host verdicts behind this alert */
    const char *src = JStr(ev, "src_ip", NULL), *dst = JStr(ev, "dest_ip", NULL);
    double now = 0;
    if (src == NULL || dst == NULL || !ParseTs(JStr(ev, "timestamp", NULL), &now))
        return;
    Key ks, kd;
    KeyFromIpStr(src, &ks);
    KeyFromIpStr(dst, &kd);
    const float ss = HostScoreGet(&ks, now), ds = HostScoreGet(&kd, now);
    const int sdet = HostDetectorsGet(&ks, now), ddet = HostDetectorsGet(&kd, now);
    if (ss > 0 || ds > 0 || sdet || ddet) {
        SCJbOpenObject(jb, "ml");
        SCJbSetString(jb, "model", ML_MODEL_NAME);
        SCJbSetFloat(jb, "src_host_score", ss);
        SCJbSetFloat(jb, "dest_host_score", ds);
        const int masks[2] = { sdet, ddet };
        const char *names[2] = { "src_host_detectors", "dest_host_detectors" };
        for (int side = 0; side < 2; side++) {
            if (masks[side] == 0)
                continue;
            SCJbOpenArray(jb, names[side]);
            for (int i = 0; i < ML_DET_COUNT; i++)
                if (masks[side] & (1 << i))
                    SCJbAppendString(jb, ML_DET_NAMES[i]);
            SCJbClose(jb);
        }
        SCJbClose(jb);
    }
}

/** \brief DNS tunnel detector, on every DNS request record */
static void OnDnsDetect(const json_t *ev, SCJsonBuilder *jb)
{
    const json_t *d = json_object_get(ev, "dns");
    const char *type = JStr(d, "type", NULL);
    if (type == NULL || strcmp(type, "request") != 0)
        return;
    const char *q = JStr(d, "rrname", NULL);
    const json_t *qs = json_object_get(d, "queries");
    if (json_array_size(qs) > 0)
        q = JStr(json_array_get(qs, 0), "rrname", NULL);
    double t;
    const char *src = JStr(ev, "src_ip", NULL);
    if (q == NULL || src == NULL || !ParseTs(JStr(ev, "timestamp", NULL), &t))
        return;
    char base[256];
    const int n = MlBehavDnsRequest(src, q, t, base, sizeof(base));
    if (n > 0) {
        SCJbOpenObject(jb, "ml");
        SCJbSetString(jb, "detector", ML_DET_NAMES[ML_DET_DNS_TUNNEL]);
        SCJbSetString(jb, "domain", base);
        SCJbSetUint(jb, "queries_in_window", (uint64_t)n);
        SCJbClose(jb);
        HostVerdictSet(src, t, -1.0f, ML_DET_DNS_TUNNEL);
        return;
    }
    char dom[256];
    const int nd = MlBehavDnsDga(src, q, t, dom, sizeof(dom));
    if (nd == 0)
        return;
    SCJbOpenObject(jb, "ml");
    SCJbSetString(jb, "detector", ML_DET_NAMES[ML_DET_DGA]);
    SCJbSetString(jb, "domain", dom);
    SCJbSetUint(jb, "domains_in_window", (uint64_t)nd);
    SCJbClose(jb);
    HostVerdictSet(src, t, -1.0f, ML_DET_DGA);
}

static void OnAppLayer(const json_t *ev, const char *et, Flow *f)
{
    MlFlow *m = MlFlowGet(f, true);
    if (m == NULL)
        return;
    if (strcmp(et, "dns") == 0) {
        const json_t *d = json_object_get(ev, "dns");
        const char *q = JStr(d, "rrname", NULL);
        if (!Truthy(q)) {
            q = NULL;
            const json_t *qs = json_object_get(d, "queries");
            size_t i;
            const json_t *it;
            json_array_foreach (qs, i, it) {
                const char *r = JStr(it, "rrname", NULL);
                if (Truthy(r)) {
                    q = r;
                    break;
                }
            }
        }
        if (Truthy(q) && m->dns_q == NULL)
            SetStr(&m->dns_q, q);
        const char *rc = JStr(d, "rcode", NULL);
        if (rc && strcmp(rc, "NXDOMAIN") == 0)
            m->dns_nx = 1;
    } else if (strcmp(et, "tls") == 0) {
        SetStr(&m->sni, JStr(json_object_get(ev, "tls"), "sni", ""));
        m->tls = 1;
    } else { /* http */
        const json_t *h = json_object_get(ev, "http");
        SetStr(&m->url, JStr(h, "url", ""));
        SetStr(&m->ua, JStr(h, "http_user_agent", ""));
        m->status = (int64_t)JNum(h, "status", 0);
    }
}

static bool BeaconKeyFromEve(const json_t *ev, int dport, uint8_t key[ML_BEACON_KEY_LEN]);

static void OnFlow(const json_t *ev, Flow *f, SCJsonBuilder *jb)
{
    MlFlow *meta = f ? MlFlowGet(f, false) : NULL;
    float x[ML_MODEL_NFEATURES];
    double end;
    if (!EveVector(ev, meta, x, &end)) /* every flow feeds the host context */
        return;
    const char *src = JStr(ev, "src_ip", "");
    const json_t *fl = json_object_get(ev, "flow");

    /* beacon detector: request size and protocol of every flow (the start
     * times were taken in OnFlowInit) */
    uint8_t bkey[ML_BEACON_KEY_LEN];
    const int dport = (int)JNum(ev, "dest_port", 0);
    if (BeaconKeyFromEve(ev, dport, bkey))
        MlBehavFlowEnd(
                bkey, dport, JStr(ev, "app_proto", NULL), end, JNum(fl, "bytes_toserver", 0));
    const bool beacon = meta && meta->beacon;

    SCJbOpenObject(jb, "ml");
    SCJbSetString(jb, "model", ML_MODEL_NAME);
    float s = -1.0f;
    if (json_is_true(json_object_get(fl, "alerted")) && meta && meta->sig) {
        SCJbSetString(jb, "label", "signature"); /* fast path already caught it */
    } else {
        s = ml_model_score(x);
        const char *label = s >= cfg.alert_thr   ? "anomalous"
                            : s >= cfg.event_thr ? "suspicious"
                                                 : "normal";
        SCJbSetFloat(jb, "score", round((double)s * 1e6) / 1e6);
        SCJbSetString(jb, "label", label);
    }
    if (beacon) {
        SCJbSetString(jb, "detector", ML_DET_NAMES[ML_DET_BEACON]);
        SCJbOpenObject(jb, "beacon");
        SCJbSetFloat(jb, "interval", round(meta->bh.interval * 1e3) / 1e3);
        SCJbSetFloat(jb, "interval_cv", round(meta->bh.interval_cv * 1e4) / 1e4);
        SCJbSetFloat(jb, "size_cv", round(meta->bh.size_cv * 1e4) / 1e4);
        SCJbSetUint(jb, "flows", (uint64_t)meta->bh.flows);
        SCJbClose(jb);
    }
    SCJbClose(jb);
    if (s >= cfg.event_thr)
        HostVerdictSet(src, end, s, -1);
}

static int ProtoNum(const char *proto)
{
    static const struct {
        const char *name;
        int num;
    } t[] = { { "TCP", 6 }, { "UDP", 17 }, { "ICMP", 1 }, { "IPv6-ICMP", 58 }, { "SCTP", 132 } };
    for (size_t i = 0; proto && i < ARRAY_SIZE(t); i++)
        if (strcmp(proto, t[i].name) == 0)
            return t[i].num;
    return 0;
}

/** \brief beacon pair key of a flow record; false if the addresses do not parse */
static bool BeaconKeyFromEve(const json_t *ev, int dport, uint8_t key[ML_BEACON_KEY_LEN])
{
    uint8_t s[16] = { 0 }, d[16] = { 0 };
    const char *src = JStr(ev, "src_ip", ""), *dst = JStr(ev, "dest_ip", "");
    int fam;
    if (inet_pton(AF_INET, src, s) == 1 && inet_pton(AF_INET, dst, d) == 1)
        fam = 4;
    else if (inet_pton(AF_INET6, src, s) == 1 && inet_pton(AF_INET6, dst, d) == 1)
        fam = 6;
    else
        return false;
    MlBeaconKey(key, fam, s, d, dport, ProtoNum(JStr(ev, "proto", NULL)));
    return true;
}

/** \brief flow created (worker thread, packet order): beacon start times */
static void OnFlowInit(ThreadVars *tv, Flow *f, const Packet *p, void *user)
{
    if (f == NULL || p == NULL || !(PacketIsIPv4(p) || PacketIsIPv6(p)))
        return;
    uint8_t s[16] = { 0 }, d[16] = { 0 };
    const int fam = PacketIsIPv4(p) ? 4 : 6;
    memcpy(s, p->src.address.address_un_data8, fam == 4 ? 4 : 16);
    memcpy(d, p->dst.address.address_un_data8, fam == 4 ? 4 : 16);
    uint8_t key[ML_BEACON_KEY_LEN];
    MlBeaconKey(key, fam, s, d, p->dp, p->proto);
    const double t = (double)SCTIME_SECS(p->ts) + (double)SCTIME_USECS(p->ts) / 1e6;
    MlBeaconHit bh;
    if (!MlBehavFlowStart(key, p->dp, t, &bh))
        return;
    MlFlow *m = MlFlowGet(f, true);
    if (m) {
        m->beacon = true;
        m->bh = bh;
    }
    Key hk;
    KeyFromAddr(&p->src, &hk);
    HostVerdictSetKey(&hk, t, -1.0f, ML_DET_BEACON);
}

enum { ET_OTHER, ET_FLOW, ET_ALERT, ET_DNS, ET_TLS, ET_HTTP };

/* find "event_type" near the start of the record without parsing it */
static int SniffEventType(const uint8_t *p, size_t len)
{
    static const char needle[] = "\"event_type\":\"";
    const size_t nl = sizeof(needle) - 1;
    if (len > 512)
        len = 512;
    for (size_t i = 0; i + nl < len; i++) {
        if (memcmp(p + i, needle, nl) != 0)
            continue;
        const char *t = (const char *)p + i + nl;
        const size_t rest = len - i - nl;
#define IS(lit) (rest > sizeof(lit) - 1 && memcmp(t, lit "\"", sizeof(lit)) == 0)
        if (IS("flow"))
            return ET_FLOW;
        if (IS("alert"))
            return ET_ALERT;
        if (IS("dns"))
            return ET_DNS;
        if (IS("tls"))
            return ET_TLS;
        if (IS("http"))
            return ET_HTTP;
#undef IS
        return ET_OTHER;
    }
    return ET_OTHER;
}

static void EveCallback(ThreadVars *tv, const Packet *p, Flow *f, SCJsonBuilder *jb, void *data)
{
    const size_t len = SCJbLen(jb);
    const uint8_t *ptr = SCJbPtr(jb);
    const int et = SniffEventType(ptr, len);
    if (et == ET_OTHER || (f == NULL && et != ET_FLOW && et != ET_ALERT && et != ET_DNS))
        return;
    /* the builder holds the record minus its final '}': parse exactly what EVE will contain */
    char *buf = SCMalloc(len + 2);
    if (buf == NULL)
        return;
    memcpy(buf, ptr, len);
    buf[len] = '}';
    buf[len + 1] = '\0';
    json_error_t err;
    json_t *ev = json_loadb(buf, len + 1, 0, &err);
    SCFree(buf);
    if (ev == NULL) {
        SCLogDebug("ml-detect: cannot parse EVE record: %s", err.text);
        return;
    }
    switch (et) {
        case ET_FLOW:
            OnFlow(ev, f, jb);
            break;
        case ET_ALERT:
            OnAlert(ev, f, jb);
            break;
        case ET_DNS:
            if (f)
                OnAppLayer(ev, "dns", f);
            OnDnsDetect(ev, jb);
            break;
        case ET_TLS:
            OnAppLayer(ev, "tls", f);
            break;
        default:
            OnAppLayer(ev, "http", f);
            break;
    }
    json_decref(ev);
}

/* ------------------------------------------------------ ml.score keyword
 *   ml.score:>=0.864;          source host's verdict (default)
 *   ml.score:>0.5,dst;         destination host
 *   ml.score:>=0.1324,either;  either side
 * Host verdict = max score of its flows over the last host-ttl seconds (0 if none). */
typedef struct {
    int op; /* 0 >, 1 >=, 2 <, 3 <=, 4 = */
    float v;
    int side; /* 0 src, 1 dst, 2 either */
} MlScoreData;

static bool Cmp(int op, float a, float b)
{
    switch (op) {
        case 0:
            return a > b;
        case 1:
            return a >= b;
        case 2:
            return a < b;
        case 3:
            return a <= b;
        default:
            return a == b;
    }
}

static int MlScoreMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    const MlScoreData *d = (const MlScoreData *)ctx;
    const double now = (double)SCTIME_SECS(p->ts);
    Key k;
    if (d->side != 1) {
        KeyFromAddr(&p->src, &k);
        if (Cmp(d->op, HostScoreGet(&k, now), d->v))
            return 1;
    }
    if (d->side != 0) {
        KeyFromAddr(&p->dst, &k);
        if (Cmp(d->op, HostScoreGet(&k, now), d->v))
            return 1;
    }
    return 0;
}

static int MlScoreSetup(DetectEngineCtx *de_ctx, Signature *s, const char *arg)
{
    char buf[64];
    MlScoreData *d = NULL;
    if (arg == NULL || strlcpy(buf, arg, sizeof(buf)) >= sizeof(buf))
        goto bad;
    d = SCCalloc(1, sizeof(*d));
    if (d == NULL)
        return -1;
    char *a = buf, *side = strchr(buf, ',');
    while (*a == ' ')
        a++;
    if (side) {
        *side++ = '\0';
        while (*side == ' ')
            side++;
        if (strcmp(side, "src") == 0)
            d->side = 0;
        else if (strcmp(side, "dst") == 0)
            d->side = 1;
        else if (strcmp(side, "either") == 0)
            d->side = 2;
        else
            goto bad;
    }
    if (strncmp(a, ">=", 2) == 0) {
        d->op = 1;
        a += 2;
    } else if (strncmp(a, "<=", 2) == 0) {
        d->op = 3;
        a += 2;
    } else if (*a == '>') {
        d->op = 0;
        a++;
    } else if (*a == '<') {
        d->op = 2;
        a++;
    } else if (*a == '=') {
        d->op = 4;
        a++;
    } else {
        d->op = 1; /* bare number means >= */
    }
    char *end;
    d->v = strtof(a, &end);
    while (*end == ' ')
        end++;
    if (end == a || *end != '\0' || !(d->v >= 0 && d->v <= 1))
        goto bad;
    if (SCSigMatchAppendSMToList(
                de_ctx, s, ml_score_kw_id, (SigMatchCtx *)d, DETECT_SM_LIST_MATCH) == NULL) {
        SCFree(d);
        return -1;
    }
    return 0;
bad:
    SCFree(d);
    SCLogError("ml.score: invalid argument \"%s\" (expected e.g. >=0.864[,src|dst|either])",
            arg ? arg : "");
    return -1;
}

static void MlScoreFree(DetectEngineCtx *de_ctx, void *ptr)
{
    SCFree(ptr);
}

static void MlScoreRegister(void)
{
    SCSigTableAppLiteElmt kw = {
        .name = "ml.score",
        .desc = "match on the ML behavioural verdict of a host",
        .url = "/plugins/ml-detect.html#ml-score",
        .flags = SIGMATCH_QUOTES_OPTIONAL,
        .Setup = MlScoreSetup,
        .Free = MlScoreFree,
    };
    ml_score_kw_id = SCDetectHelperKeywordRegister(&kw);
    if (ml_score_kw_id == UINT16_MAX) {
        FatalError("ml-detect: failed to register the ml.score keyword");
    }
    SCDetectHelperKeywordPacketMatchRegister(ml_score_kw_id, MlScoreMatch);
}

/* --------------------------------------------------- ml.detector keyword
 *   ml.detector:dns_tunnel;        a detector fired for the source host (default)
 *   ml.detector:beacon,dst;        ... for the destination host
 *   ml.detector:beacon,either;     ... for either host
 * within the last host-ttl seconds. */
typedef struct {
    int det;
    int side; /* 0 src, 1 dst, 2 either */
} MlDetectorData;

static int MlDetectorMatch(
        DetectEngineThreadCtx *det_ctx, Packet *p, const Signature *s, const SigMatchCtx *ctx)
{
    const MlDetectorData *d = (const MlDetectorData *)ctx;
    const double now = (double)SCTIME_SECS(p->ts);
    Key k;
    if (d->side != 1) {
        KeyFromAddr(&p->src, &k);
        if (HostDetectorsGet(&k, now) & (1 << d->det))
            return 1;
    }
    if (d->side != 0) {
        KeyFromAddr(&p->dst, &k);
        if (HostDetectorsGet(&k, now) & (1 << d->det))
            return 1;
    }
    return 0;
}

static int MlDetectorSetup(DetectEngineCtx *de_ctx, Signature *s, const char *arg)
{
    char buf[64];
    MlDetectorData *d = NULL;
    if (arg == NULL || strlcpy(buf, arg, sizeof(buf)) >= sizeof(buf))
        goto bad;
    d = SCCalloc(1, sizeof(*d));
    if (d == NULL)
        return -1;
    char *name = buf, *side = strchr(buf, ',');
    if (side) {
        *side++ = '\0';
        while (*side == ' ')
            side++;
        if (strcmp(side, "src") == 0)
            d->side = 0;
        else if (strcmp(side, "dst") == 0)
            d->side = 1;
        else if (strcmp(side, "either") == 0)
            d->side = 2;
        else
            goto bad;
    }
    while (*name == ' ')
        name++;
    char *e = name + strlen(name);
    while (e > name && e[-1] == ' ')
        *--e = '\0';
    d->det = -1;
    for (int i = 0; i < ML_DET_COUNT; i++)
        if (strcmp(name, ML_DET_NAMES[i]) == 0)
            d->det = i;
    if (d->det < 0)
        goto bad;
    if (SCSigMatchAppendSMToList(
                de_ctx, s, ml_detector_kw_id, (SigMatchCtx *)d, DETECT_SM_LIST_MATCH) == NULL) {
        SCFree(d);
        return -1;
    }
    return 0;
bad:
    SCFree(d);
    SCLogError("ml.detector: invalid argument \"%s\" (expected dns_tunnel, beacon or dga, "
               "optionally followed by ,src ,dst or ,either)",
            arg ? arg : "");
    return -1;
}

static void MlDetectorRegister(void)
{
    SCSigTableAppLiteElmt kw = {
        .name = "ml.detector",
        .desc = "match hosts flagged by an ml-detect behavioural detector",
        .url = "/plugins/ml-detect.html#ml-detector",
        .flags = SIGMATCH_QUOTES_OPTIONAL,
        .Setup = MlDetectorSetup,
        .Free = MlScoreFree,
    };
    ml_detector_kw_id = SCDetectHelperKeywordRegister(&kw);
    if (ml_detector_kw_id == UINT16_MAX) {
        FatalError("ml-detect: failed to register the ml.detector keyword");
    }
    SCDetectHelperKeywordPacketMatchRegister(ml_detector_kw_id, MlDetectorMatch);
}

/* --------------------------------------------------------------- plugin */
static void ReadConfig(void)
{
    int b;
    intmax_t i;
    double d;
    if (SCConfGetBool("ml-detect.enabled", &b) == 1)
        cfg.enabled = b;
    if (SCConfGetDouble("ml-detect.alert-threshold", &d) == 1)
        cfg.alert_thr = d;
    if (SCConfGetDouble("ml-detect.event-threshold", &d) == 1)
        cfg.event_thr = d;
    if (SCConfGetDouble("ml-detect.host-ttl", &d) == 1 && d > 0)
        cfg.host_ttl = d;
    if (SCConfGetDouble("ml-detect.window", &d) == 1 && d > 0)
        cfg.window = d;
    if (SCConfGetInt("ml-detect.sig-max-severity", &i) == 1)
        cfg.sig_max_severity = i;
    if (SCConfGetBool("ml-detect.engine-events-count", &b) == 1)
        cfg.engine_events_count = b;
    if (SCConfGetInt("ml-detect.max-hosts", &i) == 1 && i > 0)
        cfg.max_hosts = i;
    if (SCConfGetInt("ml-detect.max-score-hosts", &i) == 1 && i > 0)
        cfg.max_score_hosts = i;
    if (cfg.window != 60.0)
        SCLogWarning("ml-detect: window %.0fs differs from the 60s the model was trained with",
                cfg.window);
    MlBehavReadConfig();
}

static void MlDetectInit(void)
{
    ReadConfig();
    /* the keywords are registered even when disabled, so rules using them still load */
    MlScoreRegister();
    MlDetectorRegister();
    if (!cfg.enabled) {
        SCLogNotice("ml-detect: disabled by config (ml.score and ml.detector never match)");
        return;
    }
    flow_storage_id = SCFlowStorageRegister("ml-detect", MlFlowFree);
    if (flow_storage_id.id < 0) {
        SCLogError("ml-detect: cannot register flow storage; disabled");
        return;
    }
    if (!SCEveRegisterCallback(EveCallback, NULL)) {
        SCLogError("ml-detect: cannot register EVE callback; disabled");
        return;
    }
    if (!SCFlowRegisterInitCallback(OnFlowInit, NULL)) {
        SCLogError("ml-detect: cannot register flow init callback; beacon detector disabled");
    }
    SCLogNotice("ml-detect: model %s (%s, sha256 %.16s), %d features, alert>=%.4f "
                "event>=%.4f, host-ttl %.0fs, max-score-hosts %jd",
            ML_MODEL_NAME, ML_MODEL_SOURCE, ML_MODEL_SHA256, ML_MODEL_NFEATURES, cfg.alert_thr,
            cfg.event_thr, cfg.host_ttl, cfg.max_score_hosts);
    MlBehavLogConfig();
}

const SCPlugin PluginRegistration = {
    .version = SC_API_VERSION,
    .suricata_version = SC_PACKAGE_VERSION,
    .name = "ml-detect",
    .plugin_version = "0.3.0",
    .author = "suricata-ml",
    .license = "GPLv2",
    .Init = MlDetectInit,
};

const SCPlugin *SCPluginRegister(void)
{
    return &PluginRegistration;
}
