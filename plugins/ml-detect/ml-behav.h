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
 * Rule-based behavioural detectors of the ml-detect plugin, for patterns the
 * per-flow model cannot see: DNS tunnelling (many high-entropy subdomains of
 * one parent domain) and beaconing (regular, same-size connections).
 */

#ifndef ML_BEHAV_H
#define ML_BEHAV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ML_DET_DNS_TUNNEL = 0,
    ML_DET_BEACON,
    ML_DET_DGA,
    ML_DET_COUNT,
};

extern const char *const ML_DET_NAMES[ML_DET_COUNT];

typedef struct MlBeaconHit {
    double interval;    /* mean seconds between connections */
    double interval_cv; /* coefficient of variation of the intervals */
    double size_cv;     /* coefficient of variation of the request sizes */
    int flows;          /* connections the decision was based on */
} MlBeaconHit;

void MlBehavReadConfig(void);
void MlBehavLogConfig(void);

/**
 * \brief Feed one DNS request.
 * \param base receives the parent domain (last two labels) on a hit
 * \retval number of suspicious queries in the current window if the detector
 *         fires, 0 otherwise
 */
int MlBehavDnsRequest(const char *client, const char *qname, double t, char *base, size_t base_len);

/**
 * \brief Feed one DNS request to the DGA detector.
 *
 * Counts distinct registrable domains (last two labels) whose second-level
 * label is long and high-entropy, per client and window. Malware using a domain
 * generation algorithm queries many random-looking domains; a normal client
 * reaches few distinct such domains in a window. This is the complement of the
 * tunnel detector, which counts repeated high-entropy subdomains of ONE parent.
 *
 * \param dom receives an example registrable domain on a hit
 * \retval number of distinct DGA-like domains in the window if it fires, else 0
 */
int MlBehavDnsDga(const char *client, const char *qname, double t, char *dom, size_t dom_len);

/* pair key: family, src[16], dst[16], dport[2], proto */
#define ML_BEACON_KEY_LEN 36

void MlBeaconKey(uint8_t key[ML_BEACON_KEY_LEN], int family, const uint8_t src[16],
        const uint8_t dst[16], int dport, int proto);

/**
 * \brief A flow was created (packet order): record the connection start.
 * \retval true if the pair now looks like a beacon
 */
bool MlBehavFlowStart(const uint8_t *key, int dport, double t, MlBeaconHit *hit);

/** \brief A flow record was logged: record its request size and protocol. */
void MlBehavFlowEnd(
        const uint8_t *key, int dport, const char *app, double t, double bytes_toserver);

/* provided by ml-detect.c: string length and Shannon entropy over code points */
double MlStrLen(const char *s);
double MlEntropy(const char *s);

#endif /* ML_BEHAV_H */
