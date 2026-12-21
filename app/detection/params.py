"""
Shared anomaly-detection parameters.

One source of truth so the batch detector that runs in production and
the offline evaluation in evaluation.py use the same contamination
value. If they drift apart, the precision/recall table in the README
stops describing the detector that actually runs.
"""

# Expected share of outlier sources in the scored population, roughly
# one source in twelve. The demo seed has 2 attacker sources among 26
# scored sources (about 8 percent) and the evaluation dataset is built
# with a similar share, so 0.08 is the honest prior for both instead of
# sklearn's opaque "auto". A larger value forces the model to flag a
# fixed share of the population, which on a mostly-normal population
# means flagging ordinary hosts just to fill the quota.
ANOMALY_CONTAMINATION = 0.08
