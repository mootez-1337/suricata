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
 * DNS tunnel and beacon detectors.
 *
 * dns_tunnel  per (client, parent domain) and fixed window, count requests whose
 *             subdomain is long and high-entropy; fire from the threshold on.
 *             Runs on every DNS request as it is logged, so a tunnel that lives
 *             in one long flow is seen while it runs.
 *
 * beacon      per (src, dst, dport, proto) keep the most recent flow starts
 *             (sorted by start time, since flows are logged out of order) and
 *             request sizes; fire when there are enough flows, the mean interval
 *             is in range and both intervals and sizes are regular.
 *
 * Both tables are bounded and evict the least recently updated entry.
 */

#include "suricata-common.h"
#include "conf.h"
#include "util-debug.h"

#include <math.h>
#include <pthread.h>

#include "ml-behav.h"

const char *const ML_DET_NAMES[ML_DET_COUNT] = { "dns_tunnel", "beacon", "dga" };

/* flows judged per decision (beacon.history) is at most BEACON_MAX_HISTORY; up to
 * BEACON_STORE starts are kept so that a flow created late by a lagging worker
 * thread still finds its place instead of leaving a gap */
#define BEACON_MAX_HISTORY 24
#define BEACON_STORE       40

static struct {
    bool dns_enabled;
    double dns_window;
    intmax_t dns_min_sub_len;
    double dns_min_entropy;
    intmax_t dns_threshold;
    intmax_t dns_max_entries;

    bool beacon_enabled;
    intmax_t beacon_history;
    intmax_t beacon_min_flows;
    intmax_t beacon_min_sizes;
    double beacon_min_interval, beacon_max_interval;
    double beacon_max_interval_cv, beacon_max_size_cv;
    intmax_t beacon_max_entries;

    bool dga_enabled;
    double dga_window;
    intmax_t dga_min_sld_len;
    double dga_min_entropy;
    intmax_t dga_threshold;
    intmax_t dga_max_entries;
} bcfg = {
    .dns_enabled = true,
    .dns_window = 60.0,
    .dns_min_sub_len = 24,
    .dns_min_entropy = 3.5,
    .dns_threshold = 30,
    .dns_max_entries = 50000,

    .beacon_enabled = true,
    .beacon_history = 12,
    .beacon_min_flows = 8,
    .beacon_min_sizes = 3,
    .beacon_min_interval = 2.0,
    .beacon_max_interval = 3600.0,
    .beacon_max_interval_cv = 0.25,
    .beacon_max_size_cv = 0.3,
    .beacon_max_entries = 50000,

    .dga_enabled = true,
    .dga_window = 60.0,
    .dga_min_sld_len = 10,
    .dga_min_entropy = 3.2,
    .dga_threshold = 10,
    .dga_max_entries = 50000,
};

/* services that are periodic by design */
static const int BEACON_SKIP_PORTS[] = { 53, 123, 67, 68, 5353, 137, 138, 1900, 5355 };
static const char *BEACON_SKIP_APPS[] = { "dns", "ntp", "dhcp" };

/* ------------------------------------------------------------ LRU table
 * String keys, fixed-size zeroed value per entry, one mutex per table. */
typedef struct LruEnt_ {
    struct LruEnt_ *next;                /* bucket chain */
    struct LruEnt_ *lru_prev, *lru_next; /* cold -> hot */
    uint64_t h;
    double t; /* last update */
    char *key;
    void *val;
} LruEnt;

typedef struct {
    LruEnt **b;
    size_t nb, n;
    LruEnt *cold, *hot;
    size_t val_size;
    pthread_mutex_t lock;
} LruTable;

static LruTable dns_tab = { .val_size = 0, .lock = PTHREAD_MUTEX_INITIALIZER };
static LruTable beacon_tab = { .val_size = 0, .lock = PTHREAD_MUTEX_INITIALIZER };
static LruTable dga_tab = { .val_size = 0, .lock = PTHREAD_MUTEX_INITIALIZER };

static uint64_t StrHash(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 1099511628211ULL;
    }
    return h;
}

static void LruUnlink(LruTable *t, LruEnt *e)
{
    if (e->lru_prev)
        e->lru_prev->lru_next = e->lru_next;
    else
        t->cold = e->lru_next;
    if (e->lru_next)
        e->lru_next->lru_prev = e->lru_prev;
    else
        t->hot = e->lru_prev;
    e->lru_prev = e->lru_next = NULL;
}

static void LruPushHot(LruTable *t, LruEnt *e)
{
    e->lru_prev = t->hot;
    e->lru_next = NULL;
    if (t->hot)
        t->hot->lru_next = e;
    t->hot = e;
    if (t->cold == NULL)
        t->cold = e;
}

static void LruEvict(LruTable *t, LruEnt *e)
{
    LruUnlink(t, e);
    for (LruEnt **pp = &t->b[e->h & (t->nb - 1)]; *pp; pp = &(*pp)->next) {
        if (*pp == e) {
            *pp = e->next;
            break;
        }
    }
    t->n--;
    SCFree(e);
}

static bool LruGrow(LruTable *t)
{
    size_t nb = t->nb ? t->nb * 2 : 64;
    LruEnt **b = SCCalloc(nb, sizeof(*b));
    if (b == NULL)
        return false;
    for (size_t i = 0; i < t->nb; i++) {
        for (LruEnt *x = t->b[i], *nx; x; x = nx) {
            nx = x->next;
            x->next = b[x->h & (nb - 1)];
            b[x->h & (nb - 1)] = x;
        }
    }
    SCFree(t->b);
    t->b = b;
    t->nb = nb;
    return true;
}

/**
 * \brief find or create the entry for key, mark it updated at now
 *
 * Entries not updated for ttl seconds are dropped first; if the table is still
 * full the least recently updated entry is evicted. Caller holds t->lock.
 */
static LruEnt *LruUpsert(LruTable *t, const char *key, double now, double ttl, intmax_t max)
{
    const uint64_t h = StrHash(key);
    LruEnt *e = NULL;
    if (t->nb) {
        for (e = t->b[h & (t->nb - 1)]; e; e = e->next)
            if (e->h == h && strcmp(e->key, key) == 0)
                break;
    }
    if (e == NULL) {
        while (t->cold && now - t->cold->t > ttl)
            LruEvict(t, t->cold);
        while (t->cold && (intmax_t)t->n >= max)
            LruEvict(t, t->cold);
        if (t->n >= t->nb && !LruGrow(t))
            return NULL;
        const size_t kl = strlen(key) + 1;
        e = SCCalloc(1, sizeof(*e) + t->val_size + kl);
        if (e == NULL)
            return NULL;
        e->val = (uint8_t *)(e + 1);
        e->key = (char *)e->val + t->val_size;
        memcpy(e->key, key, kl);
        e->h = h;
        e->t = now;
        e->next = t->b[h & (t->nb - 1)];
        t->b[h & (t->nb - 1)] = e;
        t->n++;
    } else {
        LruUnlink(t, e);
        if (now > e->t)
            e->t = now;
    }
    LruPushHot(t, e);
    return e;
}

/* ---------------------------------------------------------- dns tunnel */
typedef struct {
    double start;
    int64_t count;
} DnsWin;

int MlBehavDnsRequest(const char *client, const char *qname, double t, char *base, size_t base_len)
{
    if (!bcfg.dns_enabled || client == NULL || qname == NULL)
        return 0;
    char q[512];
    if (strlcpy(q, qname, sizeof(q)) >= sizeof(q))
        return 0;
    size_t len = strlen(q);
    while (len && q[len - 1] == '.')
        q[--len] = '\0';
    /* parent domain = last two labels; the rest is the subdomain */
    char *last = strrchr(q, '.');
    if (last == NULL)
        return 0;
    char *p = last;
    while (p > q && p[-1] != '.')
        p--;
    if (p == q) /* only two labels: no subdomain */
        return 0;
    p[-1] = '\0'; /* q = subdomain, p = parent domain */
    if (MlStrLen(q) < (double)bcfg.dns_min_sub_len || MlEntropy(q) < bcfg.dns_min_entropy)
        return 0;

    char key[600];
    snprintf(key, sizeof(key), "%s|%s", client, p);
    int fired = 0;
    pthread_mutex_lock(&dns_tab.lock);
    LruEnt *e = LruUpsert(&dns_tab, key, t, bcfg.dns_window, bcfg.dns_max_entries);
    if (e) {
        DnsWin *w = e->val;
        if (w->count == 0 || t - w->start > bcfg.dns_window) {
            w->start = t;
            w->count = 0;
        }
        w->count++;
        if (w->count >= bcfg.dns_threshold)
            fired = (int)w->count;
    }
    pthread_mutex_unlock(&dns_tab.lock);
    if (fired && base)
        strlcpy(base, p, base_len);
    return fired;
}

/* ----------------------------------------------------------------- dga
 * Per client and window, count distinct registrable domains (last two labels)
 * whose second-level label is long and high-entropy. A DGA client reaches many
 * such domains; a normal client reaches few. Keyed on the client only, so one
 * query to each of many random domains is caught, which the tunnel detector
 * (keyed on client+parent) is not built to see. */
#define DGA_WINDOW_MAX 64
typedef struct {
    double start;
    int n;                        /* distinct DGA-like registrable domains this window */
    uint64_t dom[DGA_WINDOW_MAX]; /* their hashes, for dedup */
} DgaWin;

int MlBehavDnsDga(const char *client, const char *qname, double t, char *dom, size_t dom_len)
{
    if (!bcfg.dga_enabled || client == NULL || qname == NULL)
        return 0;
    char q[512];
    if (strlcpy(q, qname, sizeof(q)) >= sizeof(q))
        return 0;
    size_t len = strlen(q);
    while (len && q[len - 1] == '.')
        q[--len] = '\0';
    /* registrable domain = last two labels; second-level label = the left one */
    char *tld = strrchr(q, '.');
    if (tld == NULL) /* a single label, e.g. "localhost": no registrable domain */
        return 0;
    char *sld = tld;
    while (sld > q && sld[-1] != '.')
        sld--;
    const size_t sld_len = (size_t)(tld - sld); /* length of the second-level label */
    char label[256];
    if (sld_len == 0 || sld_len >= sizeof(label))
        return 0;
    memcpy(label, sld, sld_len);
    label[sld_len] = '\0';
    if (MlStrLen(label) < (double)bcfg.dga_min_sld_len || MlEntropy(label) < bcfg.dga_min_entropy)
        return 0;
    const uint64_t dh = StrHash(sld); /* hash of the registrable domain "sld.tld" */

    int fired = 0;
    pthread_mutex_lock(&dga_tab.lock);
    LruEnt *e = LruUpsert(&dga_tab, client, t, bcfg.dga_window, bcfg.dga_max_entries);
    if (e) {
        DgaWin *w = e->val;
        if (w->n == 0 || t - w->start > bcfg.dga_window) {
            w->start = t;
            w->n = 0;
        }
        bool seen = false;
        for (int i = 0; i < w->n; i++) {
            if (w->dom[i] == dh) {
                seen = true;
                break;
            }
        }
        if (!seen && w->n < DGA_WINDOW_MAX)
            w->dom[w->n++] = dh;
        if (w->n >= bcfg.dga_threshold)
            fired = w->n;
    }
    pthread_mutex_unlock(&dga_tab.lock);
    if (fired && dom)
        strlcpy(dom, sld, dom_len); /* an example registrable domain */
    return fired;
}

/* -------------------------------------------------------------- beacon
 * Connection starts are taken when Suricata creates the flow (packet order),
 * not when it logs it: flow records are logged by the flow manager in hash-row
 * order, up to minutes late, which leaves gaps in any "last N" window.
 * Request sizes are only known when the flow is logged; their order does not
 * matter for the size check. */
typedef struct {
    int n;                      /* starts kept */
    double start[BEACON_STORE]; /* sorted ascending */
    int ns, si;                 /* sizes kept, next slot (ring) */
    double size[BEACON_MAX_HISTORY];
    bool skip; /* periodic-by-design protocol seen on this pair */
} BeaconHist;

/* coefficient of variation (population std / mean); infinite if mean <= 0 */
static double Cv(const double *x, int n, double *mean_out)
{
    double m = 0;
    for (int i = 0; i < n; i++)
        m += x[i];
    m /= n;
    if (mean_out)
        *mean_out = m;
    if (m <= 0)
        return INFINITY;
    double v = 0;
    for (int i = 0; i < n; i++)
        v += (x[i] - m) * (x[i] - m);
    return sqrt(v / n) / m;
}

static bool SkipPort(int dport)
{
    for (size_t i = 0; i < ARRAY_SIZE(BEACON_SKIP_PORTS); i++)
        if (dport == BEACON_SKIP_PORTS[i])
            return true;
    return false;
}

static void KeyHex(const uint8_t *key, char out[ML_BEACON_KEY_LEN * 2 + 1])
{
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < ML_BEACON_KEY_LEN; i++) {
        out[2 * i] = hx[key[i] >> 4];
        out[2 * i + 1] = hx[key[i] & 0xf];
    }
    out[ML_BEACON_KEY_LEN * 2] = '\0';
}

void MlBeaconKey(uint8_t key[ML_BEACON_KEY_LEN], int family, const uint8_t src[16],
        const uint8_t dst[16], int dport, int proto)
{
    memset(key, 0, ML_BEACON_KEY_LEN);
    key[0] = (uint8_t)family;
    memcpy(key + 1, src, 16);
    memcpy(key + 17, dst, 16);
    key[33] = (uint8_t)(dport >> 8);
    key[34] = (uint8_t)dport;
    key[35] = (uint8_t)proto;
}

/** \brief LRU entry of a pair, created if needed; caller holds beacon_tab.lock */
static BeaconHist *BeaconGet(const uint8_t *key, double t)
{
    char hex[ML_BEACON_KEY_LEN * 2 + 1];
    KeyHex(key, hex);
    /* a pair idle for longer than max-interval cannot be a beacon */
    LruEnt *e = LruUpsert(&beacon_tab, hex, t, bcfg.beacon_max_interval, bcfg.beacon_max_entries);
    return e ? e->val : NULL;
}

bool MlBehavFlowStart(const uint8_t *key, int dport, double t, MlBeaconHit *hit)
{
    if (!bcfg.beacon_enabled || SkipPort(dport))
        return false;
    const int hist = (int)bcfg.beacon_history;
    bool fired = false;
    pthread_mutex_lock(&beacon_tab.lock);
    BeaconHist *b = BeaconGet(key, t);
    if (b == NULL || b->skip || (b->n == BEACON_STORE && t <= b->start[0])) {
        pthread_mutex_unlock(&beacon_tab.lock);
        return false;
    }
    /* insert in start order, keep the most recent BEACON_STORE */
    if (b->n == BEACON_STORE) {
        memmove(b->start, b->start + 1, (BEACON_STORE - 1) * sizeof(double));
        b->n--;
    }
    int pos = b->n;
    while (pos > 0 && b->start[pos - 1] > t) {
        b->start[pos] = b->start[pos - 1];
        pos--;
    }
    b->start[pos] = t;
    b->n++;

    /* sizes come from flow records, which are logged later: wait for min-sizes of
     * them before judging (0: judge on timing alone until sizes are known) */
    /* judge the most recent `hist` starts */
    const int k = b->n < hist ? b->n : hist;
    const double *w = b->start + (b->n - k);
    if (k >= bcfg.beacon_min_flows && b->ns >= bcfg.beacon_min_sizes) {
        double iv[BEACON_MAX_HISTORY], mean;
        for (int i = 0; i + 1 < k; i++)
            iv[i] = w[i + 1] - w[i];
        const double icv = Cv(iv, k - 1, &mean);
        const double scv = b->ns > 0 ? Cv(b->size, b->ns, NULL) : 0.0;
        if (mean >= bcfg.beacon_min_interval && mean <= bcfg.beacon_max_interval &&
                icv <= bcfg.beacon_max_interval_cv && scv <= bcfg.beacon_max_size_cv) {
            fired = true;
            if (hit) {
                hit->interval = mean;
                hit->interval_cv = icv;
                hit->size_cv = scv;
                hit->flows = k;
            }
        }
    }
    pthread_mutex_unlock(&beacon_tab.lock);
    return fired;
}

void MlBehavFlowEnd(const uint8_t *key, int dport, const char *app, double t, double bytes_toserver)
{
    if (!bcfg.beacon_enabled || SkipPort(dport))
        return;
    bool skip = false;
    for (size_t i = 0; app && i < ARRAY_SIZE(BEACON_SKIP_APPS); i++)
        if (strcmp(app, BEACON_SKIP_APPS[i]) == 0)
            skip = true;
    const int hist = (int)bcfg.beacon_history;
    pthread_mutex_lock(&beacon_tab.lock);
    BeaconHist *b = BeaconGet(key, t);
    if (b) {
        b->skip |= skip;
        b->size[b->si] = bytes_toserver;
        b->si = (b->si + 1) % hist;
        if (b->ns < hist)
            b->ns++;
    }
    pthread_mutex_unlock(&beacon_tab.lock);
}

/* -------------------------------------------------------------- config */
static void GetInt(const char *name, intmax_t *v, intmax_t min, intmax_t max)
{
    intmax_t i;
    if (SCConfGetInt(name, &i) == 1) {
        if (i >= min && i <= max)
            *v = i;
        else
            SCLogWarning("ml-detect: %s must be in [%jd, %jd]; keeping %jd", name, min, max, *v);
    }
}

static void GetDouble(const char *name, double *v)
{
    double d;
    if (SCConfGetDouble(name, &d) == 1) {
        if (d >= 0)
            *v = d;
        else
            SCLogWarning("ml-detect: %s must not be negative; keeping %g", name, *v);
    }
}

void MlBehavReadConfig(void)
{
    int b;
    dns_tab.val_size = sizeof(DnsWin);
    beacon_tab.val_size = sizeof(BeaconHist);
    dga_tab.val_size = sizeof(DgaWin);

    if (SCConfGetBool("ml-detect.dns-tunnel.enabled", &b) == 1)
        bcfg.dns_enabled = b;
    GetDouble("ml-detect.dns-tunnel.window", &bcfg.dns_window);
    GetInt("ml-detect.dns-tunnel.min-subdomain-length", &bcfg.dns_min_sub_len, 1, 255);
    GetDouble("ml-detect.dns-tunnel.min-entropy", &bcfg.dns_min_entropy);
    GetInt("ml-detect.dns-tunnel.threshold", &bcfg.dns_threshold, 1, INT32_MAX);
    GetInt("ml-detect.dns-tunnel.max-entries", &bcfg.dns_max_entries, 1, INTMAX_MAX);

    if (SCConfGetBool("ml-detect.beacon.enabled", &b) == 1)
        bcfg.beacon_enabled = b;
    GetInt("ml-detect.beacon.history", &bcfg.beacon_history, 3, BEACON_MAX_HISTORY);
    GetInt("ml-detect.beacon.min-flows", &bcfg.beacon_min_flows, 3, bcfg.beacon_history);
    GetInt("ml-detect.beacon.min-sizes", &bcfg.beacon_min_sizes, 0, bcfg.beacon_history);
    GetDouble("ml-detect.beacon.min-interval", &bcfg.beacon_min_interval);
    GetDouble("ml-detect.beacon.max-interval", &bcfg.beacon_max_interval);
    GetDouble("ml-detect.beacon.max-interval-cv", &bcfg.beacon_max_interval_cv);
    GetDouble("ml-detect.beacon.max-size-cv", &bcfg.beacon_max_size_cv);
    GetInt("ml-detect.beacon.max-entries", &bcfg.beacon_max_entries, 1, INTMAX_MAX);
    if (bcfg.beacon_min_flows > bcfg.beacon_history)
        bcfg.beacon_min_flows = bcfg.beacon_history;

    if (SCConfGetBool("ml-detect.dga.enabled", &b) == 1)
        bcfg.dga_enabled = b;
    GetDouble("ml-detect.dga.window", &bcfg.dga_window);
    GetInt("ml-detect.dga.min-sld-length", &bcfg.dga_min_sld_len, 1, 255);
    GetDouble("ml-detect.dga.min-entropy", &bcfg.dga_min_entropy);
    GetInt("ml-detect.dga.threshold", &bcfg.dga_threshold, 1, DGA_WINDOW_MAX);
    GetInt("ml-detect.dga.max-entries", &bcfg.dga_max_entries, 1, INTMAX_MAX);
}

void MlBehavLogConfig(void)
{
    if (bcfg.dns_enabled)
        SCLogNotice("ml-detect: dns_tunnel detector: >= %jd queries per %.0fs per client and "
                    "parent domain with subdomain >= %jd chars and entropy >= %.2f",
                bcfg.dns_threshold, bcfg.dns_window, bcfg.dns_min_sub_len, bcfg.dns_min_entropy);
    if (bcfg.beacon_enabled)
        SCLogNotice("ml-detect: beacon detector: >= %jd of the last %jd flows, interval "
                    "%.0f-%.0fs, interval cv <= %.2f, size cv <= %.2f",
                bcfg.beacon_min_flows, bcfg.beacon_history, bcfg.beacon_min_interval,
                bcfg.beacon_max_interval, bcfg.beacon_max_interval_cv, bcfg.beacon_max_size_cv);
    if (bcfg.dga_enabled)
        SCLogNotice("ml-detect: dga detector: >= %jd distinct registrable domains per %.0fs per "
                    "client with second-level label >= %jd chars and entropy >= %.2f",
                bcfg.dga_threshold, bcfg.dga_window, bcfg.dga_min_sld_len, bcfg.dga_min_entropy);
}
