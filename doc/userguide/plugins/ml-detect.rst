ml-detect
#########

The ml-detect plugin adds behavioural detection with a machine learning
model. It scores every flow when Suricata logs it, using a gradient boosted
tree model compiled into the plugin (no ML runtime is needed). It is meant
to catch activity that signatures do not describe, such as port scans,
brute force and floods.

How it works:

1. When a ``flow`` record is about to be written to EVE, the plugin builds
   77 features from it: protocol, ports, packet and byte counts, TCP flags
   and state, DNS/TLS/HTTP metadata seen on the flow, and the behaviour of
   the source host over the last 60 seconds (number of flows, distinct
   destination ports, distinct destination hosts, ratio of failed
   connections).
2. The model gives the flow a score between 0 and 1. The score and a label
   are added to the flow record in an ``ml`` object.
3. The source host keeps the highest score of its flows for ``host-ttl``
   seconds. The ``ml.score`` keyword matches on that host score, so rules
   can alert on (or drop) the host's later packets.

Flows that a signature already alerted on are not scored; their label is
``signature``.

Three rule-based behavioural detectors cover patterns the per-flow model
cannot see:

- **dns_tunnel**: runs on every DNS request as it is logged. Per client and
  parent domain (the last two labels of the query name), it counts queries
  whose subdomain is long and has high character entropy, in a fixed
  window. From ``threshold`` such queries on, the detector fires. Because it
  works on DNS transactions and not on flows, a tunnel that lives in one long
  UDP flow is caught while it runs.
- **beacon**: per (client, server, server port, protocol), keeps the start
  times of the most recent connections, taken when Suricata creates each
  flow, and the request sizes from the flow records. It fires when the mean
  interval is within range and both the intervals and the request sizes are
  regular (low coefficient of variation). Ports and protocols that are
  periodic by design (DNS, NTP, DHCP, NetBIOS, SSDP, mDNS, LLMNR) are
  skipped.
- **dga**: runs on every DNS request. Per client and window, it counts the
  distinct registrable domains (the last two labels) whose second-level
  label is long and has high character entropy. Malware using a domain
  generation algorithm queries many random-looking domains; a normal client
  reaches few distinct such domains in a window. From ``threshold`` distinct
  domains on, the detector fires. It is the complement of dns_tunnel, which
  counts repeated high-entropy subdomains of one parent domain.

A host flagged by a detector stays flagged for ``host-ttl`` seconds; the
``ml.detector`` keyword matches on it.

Installation
************

Build Suricata with the plugin enabled:

.. code-block:: console

  ./configure --enable-ml-detect

Then make sure the plugin is loaded in your ``suricata.yaml``:

.. code-block:: yaml

  plugins:
    - /usr/lib/suricata/ml-detect.so

Which should also be present in the default configuration file after
building Suricata with ml-detect support.

The ``flow`` event type must be enabled in an ``eve-log`` output, because
flows are scored as they are logged. The ``alert``, ``dns``, ``tls`` and
``http`` event types should be enabled too: they provide app-layer features
and tell the plugin which flows signatures already caught.

Configuration
*************

All settings are optional:

.. code-block:: yaml

  ml-detect:
    enabled: yes
    # Tier 1: flow label "anomalous"
    alert-threshold: 0.864
    # Tier 2: flow label "suspicious"; host scores are kept from this tier up
    event-threshold: 0.1324
    # Seconds a host score stays visible to ml.score
    host-ttl: 300
    # Host behaviour window in seconds. The model was trained with 60.
    window: 60
    # Alerts with this severity or more severe count as "a signature caught it"
    sig-max-severity: 2
    # Count engine event rules (sids 2200000-2299999) as signature detections
    engine-events-count: no
    # Number of source hosts tracked for the behaviour features
    max-hosts: 50000
    # Number of host verdicts kept for ml.score and ml.detector. When full,
    # the least recently updated host is dropped.
    max-score-hosts: 100000

    dns-tunnel:
      enabled: yes
      # Fixed counting window in seconds
      window: 60
      # Only subdomains at least this long, with at least this entropy
      # (bits per character), are counted
      min-subdomain-length: 24
      min-entropy: 3.5
      # Fire from this many counted queries per window
      threshold: 30
      # (client, parent domain) pairs tracked; least recently used dropped
      max-entries: 50000

    beacon:
      enabled: yes
      # Connections judged per decision (at most 24), and the minimum needed
      history: 12
      min-flows: 8
      # Request sizes (from flow records, logged when flows end or time
      # out) needed before judging. 0 judges on timing alone until sizes
      # are known.
      min-sizes: 3
      # Mean interval range in seconds
      min-interval: 2
      max-interval: 3600
      # Maximum coefficient of variation of the intervals and of the
      # request sizes
      max-interval-cv: 0.25
      max-size-cv: 0.3
      # (client, server, port, protocol) pairs tracked; least recently used
      # dropped. About 0.5 KB each.
      max-entries: 50000

    dga:
      enabled: yes
      # Fixed counting window in seconds
      window: 60
      # Only registrable domains whose second-level label is at least this
      # long, with at least this entropy (bits per character), are counted
      min-sld-length: 10
      min-entropy: 3.2
      # Fire from this many distinct such domains per window (at most 64)
      threshold: 10
      # Clients tracked; least recently used dropped
      max-entries: 50000

The default thresholds of the model were calibrated on benign traffic of
one network, and the detector defaults come from tests on lab traffic.
Calibrate them on your own network's benign traffic before relying on them.

EVE output
**********

Flow records get an ``ml`` object:

.. code-block:: json

  "ml": {"model": "own-gbdt-eve-v2", "score": 0.983, "label": "anomalous"}

``label`` is one of ``normal``, ``suspicious``, ``anomalous`` or
``signature``.

A flow that made the beacon detector fire when it started also gets the
detector's evidence:

.. code-block:: json

  "ml": {"model": "own-gbdt-eve-v2", "score": 0.02, "label": "normal",
         "detector": "beacon",
         "beacon": {"interval": 5.03, "interval_cv": 0.089, "size_cv": 0, "flows": 12}}

DNS request records that made the DNS tunnel detector fire get:

.. code-block:: json

  "ml": {"detector": "dns_tunnel", "domain": "evil-c2.net", "queries_in_window": 30}

DNS request records that made the DGA detector fire get an example of the
random-looking domains and the distinct count in the window:

.. code-block:: json

  "ml": {"detector": "dga", "domain": "kq3v9z7xw1m8.com", "domains_in_window": 10}

Alert records get the scores of the hosts involved and the detectors that
flagged them, when there is any:

.. code-block:: json

  "ml": {"model": "own-gbdt-eve-v2", "src_host_score": 0.98, "dest_host_score": 0.0,
         "src_host_detectors": ["beacon"]}

Keywords
********

ml.score
========

Match on the ML score of a host: the highest score of its flows over the
last ``host-ttl`` seconds, or 0 if it has none.

Rules using ``ml.score`` should check that the keyword exists with
``requires``, for example::

  requires: keyword ml.score;

Syntax::

  ml.score:[<op>]<value>[,src|dst|either];

``<op>`` is one of ``>``, ``>=``, ``<``, ``<=`` or ``=`` (default ``>=``).
``<value>`` is between 0 and 1. The score of the source host is used by
default; ``dst`` uses the destination host and ``either`` matches if either
host matches.

Examples::

  ml.score:>=0.864;
  ml.score:>0.5,dst;
  ml.score:>=0.1324,either;

Example rule (shipped as ``plugins/ml-detect/ml-detect.rules``):

.. container:: example-rule

  alert ip any any -> any any (msg:"ML behavioural: traffic from host flagged by in-engine model"; requires: keyword ml.score; ml.score:>=0.864; threshold:type limit, track by_src, count 1, seconds 300; classtype:misc-attack; sid:9000010; rev:2;)

ml.detector
===========

Match on hosts flagged by one of the behavioural detectors within the last
``host-ttl`` seconds.

Syntax::

  ml.detector:<detector>[,src|dst|either];

``<detector>`` is ``dns_tunnel``, ``beacon`` or ``dga``. The source host is
checked by default; ``dst`` checks the destination host and ``either``
matches if either host was flagged.

Examples::

  ml.detector:dns_tunnel;
  ml.detector:beacon,either;
  ml.detector:dga;

Example rules (shipped in ``plugins/ml-detect/ml-detect.rules``):

.. container:: example-rule

  alert ip any any -> any any (msg:"ML behavioural: DNS tunnelling from host"; requires: keyword ml.detector; ml.detector:dns_tunnel; threshold:type limit, track by_src, count 1, seconds 300; classtype:policy-violation; sid:9000011; rev:1;)

.. container:: example-rule

  alert ip any any -> any any (msg:"ML behavioural: beaconing from host"; requires: keyword ml.detector; ml.detector:beacon; threshold:type limit, track by_src, count 1, seconds 300; classtype:trojan-activity; sid:9000012; rev:1;)

.. container:: example-rule

  alert ip any any -> any any (msg:"ML behavioural: DGA domains from host"; requires: keyword ml.detector; ml.detector:dga; threshold:type limit, track by_src, count 1, seconds 300; classtype:trojan-activity; sid:9000013; rev:1;)

The beacon detector fires when a connection starts, so the beacon rule
matches the packets of the very connection that completed the pattern.

Limitations
***********

- Flows are scored when Suricata logs them, at flow timeout or when the
  flow ends. ``ml.score`` therefore matches a host's later packets: this
  works for scans, brute force and floods, but a single anomalous flow only
  shows up as a label on its flow record.
- A long-lived flow is scored by the model only when it ends. For DNS
  tunnels this is covered by the dns_tunnel detector, which works per query.
- The beacon detector looks at one (client, server, port, protocol) at a
  time: beacons that rotate servers or ports, or add large random jitter,
  are not detected. Legitimate periodic clients (monitoring, update checks,
  polling APIs) do match it; use ``pass`` rules or suppressions for them.
- A port scan creates one beacon table entry per (scanner, target, port);
  a large enough scan can push real beacon history out of the table
  (``beacon.max-entries``).
- When reading a pcap much faster than real time, worker threads can lag
  far behind each other and some connection starts arrive too late to be
  used. The beacon detector still fires, on fewer connections.
- The dga detector approximates the registrable domain as the last two
  labels, so a domain under a multi-label public suffix (``example.co.uk``)
  is keyed on ``co.uk``. It counts query names only, not NXDOMAIN
  responses, so a client that legitimately reaches many distinct
  random-looking hostnames (some CDNs, cloud storage) can match it; raise
  ``dga.threshold`` or use ``pass`` rules for them.
- The model was trained on CSE-CIC-IDS2018. Traffic that differs a lot from
  that dataset can raise false positives; tune the thresholds locally.
