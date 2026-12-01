# LOG-2 forensic schema notes

`diag.forensic.v1` reports use `carried_domain_unattributed_sessions` for the
number of sessions continued from earlier windows whose original domain identity
cannot be re-derived in this window. This includes a carried domain session
even when its real IP can be re-derived. It is counted once per window when the
carried session is accepted; closing or closing in a later window does not add
it again.

`domain_target_sessions` counts sessions newly created in this window where
the session was a domain session and no usable real target IP was available at
the attribution decision instant. It is incremented at observation/open time,
not at close or seal. Later resolution to a real IP does not roll the fact back,
and a carried session does not increase this field. A real IP that is obtainable
but cannot be stored is represented by counts-only/overflow/saturated degraded
state and is not a domain-target fact.

Distinct-count sketches use HyperLogLog p=10 (1024 registers). Concentration
uses SpaceSaving with 64 counters. In replacement regimes, the production
share estimate is `(count + estimate) / observed`; the classic per-key
overestimate bound is `totalAdds / 64`, and reported shares have the
corresponding bound divided by the observed denominator.

`sketch_overflow_users` is the number of distinct degraded users in the window.
Once marked degraded, a user remains counts-only for that window.
`sketch_overflow_saturated` is true when the distinct-user registry or its
budget reserve cannot record every degraded user; in that case the user count
is a lower bound and must not be treated as exact.

When `forensicUntrackedDegraded=true`, all forensic rows suppress all seven
destination sketch fields (`dest_ip_est_v4`, `dest_ip_est_v6`,
`dest_prefix_est_v4`, `dest_prefix_est_v6`, `dest_port_est`,
`dest_top1_share`, `dest_top5_share`) for the whole window and the report header
sets `sketch_overflow_saturated=true`. Saturated-window counts are successfully
recorded observations, not proven complete totals; coverage=1.0 proves only
shard delivery completeness and does not restore sketch or count completeness.

Destination IP and prefix estimates contain only real addresses: direct IP
destinations and domain destinations with an IP known in process memory.
Unresolved domains are absent from IP/prefix sketches. Concentration sketches
continue to use salted IP or domain identities; their count and error values
are estimates, not exact target frequencies.

`clock_offset_ms` and `clock_sync_state` are both absent unless an accepted
panel response provides a valid clock sample. A sample requires HTTP 202 with
the expected queued ACK, or HTTP 200 with the expected already-received ACK,
and its receive time must be in `[window_start_utc, window_end_utc)`.
Samples with a round-trip time greater than two seconds are discarded. HTTP
Date has one-second precision, so the timestamp quantization alone introduces
approximately +/-500 ms of uncertainty; RTT is additionally capped at two
seconds.
