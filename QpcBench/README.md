# QPC rollback boundary — CI-only experiment from 4af6016

The only client changes are a QPC sample just before the existing pipe Dispose and
a journal line emitted from FinishTun after Dispose and cleanup. Time-of-day is
an estimate from a prior UTC/QPC pair. No network or rollback logic is changed.

The separate probe is based on the 004 stream/owner gate. The stall fixture uses
a real blocking socket receive with a 2.5 s Winsock timeout in its own process;
the normal fixture uses the previous async stream and intentionally untrusted TLS.
Only the first read exception is recorded; EOF and TLS certificate errors are not
read exceptions. Stock control uses exactly the same stall test and independent probe.

Compare QPC integers from the same runner, matching adapter GUID, confirmed
process IDs and frequency. ±1 tick is ambiguous under Windows guidance. For
this experiment use a conservative major decision guard of 1 ms; it is not a
guaranteed bound on scheduling or exception delivery. No inference about kernel
reset time, signal receipt or stack teardown, or historical field session 005.

Build only the diagnostic app DLL, and reuse stock executable, core, Xray and
Wintun from the verified artifact. Upload sanitized evidence only. No release.
