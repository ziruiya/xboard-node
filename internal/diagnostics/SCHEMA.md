# LOG-2 forensic schema notes

`diag.forensic.v1` reports use `carried_domain_unattributed_sessions` for the
number of carried domain sessions whose window-salted identity could not be
re-derived after salt rotation. Such sessions do not contribute to destination
identity or concentration sketches in the new window. Port histograms and close
taxonomy remain available.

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
