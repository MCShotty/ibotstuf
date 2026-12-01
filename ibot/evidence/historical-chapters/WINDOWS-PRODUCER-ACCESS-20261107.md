# Windows sampled-LBR producer: checkpoint360 access history

Checkpoint364 follow-up: the user supplied the exact requested kernel hash.
Its format selection, raw INFO copy and ETW connection are now recovered;
see `WINDOWS-LBR-PRODUCER-20261107.md`. The missing-binary/producer-code
blocker below is resolved for this build. Capture metadata and generic
collector integration remain separate work. The original failed request
and sealed checkpoint360 evidence remain unchanged.

Checkpoint 360 rechecks a prerequisite for full original iBOT behavior.
The current managed environment still cannot obtain the official Windows
kernel candidate used to investigate sampled-LBR format selection. This is
an access check, with no newly recovered optimization rule or native owner.

Evidence: `evidence/20261107-windows-producer-access/`.

The environment reports current observations, running state, desired and
observed revision 269, and an enforced restricted network policy. Its
effective allowed hosts omit `msdl.microsoft.com`. A fresh request to the
previously identified official Microsoft symbol-server URL fails before TLS:

```text
<urlopen error Tunnel connection failed: 403 Forbidden>
```

The request uses inherited proxy configuration and enabled TLS verification.
No kernel bytes are downloaded. No alternate host, proxy or policy workaround
is used. The matching expected kernel metadata and the complete current
environment observation are retained. This does not establish that every
possible public source lacks the producer.

The missing RE evidence remains the Windows implementation selecting the LBR
format and copying its third information word into the sampled event. The
uploaded capture v2 also omits the relevant processor/producer format identity.
The earlier content audit's Intel driver reads HWP capabilities; it does not
supply this Windows sampled-LBR mapping. Raw bits alone therefore do not
establish a measured branch-miss counter. Full requested parity requires that
contract; this blocker is not closed by successful vector image emission.

Checkpoint 359's completed original vector/default-order/repair/alignment/
private-image connection and all 67 checks remain valid. Automatic vector
entry, broader recipes, other late-pass combinations and independent ports
also remain tracked work; no full-completion claim is made. Source298/core241/
r37/protected45 stay unchanged, and no optimizer is issued.

Unblocking the official-source path requires environment access to
`msdl.microsoft.com`; equivalent identified producer/format evidence could
also resolve the missing contract. No user benchmark, capture or command is
requested here.
