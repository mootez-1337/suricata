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
    # Number of host scores kept for ml.score. When full, the least
    # recently updated host is dropped.
    max-score-hosts: 100000

The default thresholds were calibrated on benign traffic of one network.
Calibrate them on your own network's benign traffic before relying on them.

EVE output
**********

Flow records get an ``ml`` object:

.. code-block:: json

  "ml": {"model": "own-gbdt-eve-v2", "score": 0.983, "label": "anomalous"}

``label`` is one of ``normal``, ``suspicious``, ``anomalous`` or
``signature``.

Alert records get the scores of the hosts involved, when one of them has a
score:

.. code-block:: json

  "ml": {"model": "own-gbdt-eve-v2", "src_host_score": 0.98, "dest_host_score": 0.0}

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

Limitations
***********

- Flows are scored when Suricata logs them, at flow timeout or when the
  flow ends. ``ml.score`` therefore matches a host's later packets: this
  works for scans, brute force and floods, but a single anomalous flow only
  shows up as a label on its flow record.
- A long-lived flow (for example a DNS tunnel over one UDP socket) is
  scored only when it ends.
- Periodic low-volume traffic such as C2 beaconing looks normal flow by flow
  and is not detected.
- The model was trained on CSE-CIC-IDS2018. Traffic that differs a lot from
  that dataset can raise false positives; tune the thresholds locally.
