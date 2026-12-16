# Discovery

## ARP foundation

Scout v0.1 starts with active IPv4 ARP discovery.

For each eligible interface Scout:

1. reads the interface IPv4 address and netmask in the lwIP TCP/IP context;
2. calculates usable hosts in the local subnet;
3. rejects the subnet when it exceeds maxHostsPerSubnet;
4. processes hosts in small ARP-table-aware batches;
5. reads existing public ARP mappings;
6. sends etharp_request for the batch;
7. waits for arpResponseWaitMs;
8. reads the public mapping again with etharp_find_addr;
9. merges discovered MAC/IP/interface endpoints into the registry.

The batch size is clamped to the configured lwIP ARP-table size to avoid attempting an unbounded burst against a small cache.

## Cache versus confirmed observation

ARP has an important limitation: a stable mapping can already exist before Scout sends a request. Public etharp_find_addr exposes the mapping but not enough entry age/state detail to prove that the current request received a fresh reply.

Scout therefore distinguishes:

- ArpCache: the same stable mapping existed before the request;
- ArpProbe: the mapping was absent before the request, or changed during the probe window.

Only fresh device-originated evidence advances `lastConfirmedAtMs`. For ARP that means
`ArpProbe`, never a pre-existing `ArpCache` mapping. ICMP replies and validated direct
mDNS/DNS-SD, SSDP and NBNS responses also advance confirmation timestamps. Resolver-provided
reverse DNS and OUI metadata do not.

This prevents Scout from pretending that an old ARP cache entry or indirect metadata lookup is a
fresh liveness response.

## Continuous scanning

The default scan interval is 60 seconds. scanNow schedules an immediate scan and returns without waiting for the subnet sweep to complete.

The incremental scanner performs ARP batches with bounded waits, checks shutdown between pieces of
work, and yields between batches. An interface with no ARP targets or a subnet larger than
`maxHostsPerSubnet` emits `ScanSkipped`; an ARP operation failure emits `Error`. Interface
enumeration is also bounded. If more eligible interfaces exist than Scout can snapshot, the known
subset may still be scanned but the sweep is marked incomplete, increments `interfaceLimitDrops`,
and cannot restore coverage. Every `ScanStarted` has exactly one terminal `ScanCompleted` with
the same `scanId`. Shutdown interruption completes with `Cancelled`. The final status is
otherwise non-OK if any interface was skipped, failed or truncated, and only fully successful
sweeps increment `completedScanCount`. Coverage is updated after the sweep, so
`CoverageRestored` follows the observations that established it.

## Registry retention

Before each scan, Scout normalizes duplicate registry state and removes records older than `deviceMaxAgeMs` according to `lastSeenAtMs`. Each removal emits `DeviceExpired` with the final snapshot. The default retention age is five minutes.

Expiry is deliberately not based on `lastConfirmedAtMs`: registry retention asks whether Scout has observed a device at all, while stronger presence semantics belong to the consumer.

MAC identity is never deduplicated using IPv4 alone. A reused `(interface, IPv4)` endpoint is transferred to the most recently observed MAC so stale address ownership cannot remain duplicated in the registry.

## Enrichment providers

After ARP updates the MAC registry, Scout runs independent bounded providers:

- ICMP actively confirms already-known IPv4 endpoints and advances confirmation timestamps on replies;
- mDNS learns hostnames directly from bounded reverse-PTR queries while DNS-SD learns instance names, services, TXT metadata and dual-stack IPv6 aliases;
- SSDP/UPnP learns discovery headers plus bounded friendly-name/manufacturer/model/serial/UDN description metadata;
- optional NBNS learns legacy NetBIOS names;
- optional reverse DNS learns resolver-provided hostnames;
- an application-provided OUI resolver can attach vendor names to globally administered MAC addresses.

Provider schedules and network work budgets are separate from registry storage bounds. Provider
results are applied only while their `(interface, IPv4)` target is still owned by the same MAC.
IP-only enrichment never refreshes MAC registry retention; ARP remains the source of endpoint
ownership and `lastSeenAtMs`, while fresh direct network responses may independently advance
`lastConfirmedAtMs`. Provider failure does not invalidate ARP coverage and does not directly
define Online/Offline state. Port scanning and heuristic device-type classification remain
outside Scout's scope.

Consumers that need a coherent registry view should use `snapshotDevices()` instead of pairing
`deviceCount()` with repeated `deviceAt()` calls. The snapshot copies the compact registry,
coverage state and topology generation while holding one registry lock, so device expiration or
compaction cannot produce a mixed-generation enumeration.

## Targeted ARP monitor

Use `ScoutArpMonitor` when selected devices need a faster observation cadence
than a subnet sweep. This optional companion runs independently of discovery
and enrichment. It creates no task, performs no flash writes and leaves the
discovery registry unchanged. A cache entry can seed a destination. Only live
traffic or a caller-supplied positive confirmation refreshes the watch.

Link the application ELF with `-Wl,--wrap=etharp_input`. This requires an lwIP
build in which Ethernet input calls the external `etharp_input` symbol.
Prelinked or inlined stacks may bypass the hook. Check the ELF call path on
each target. Without the linker option, normal Scout operation is unchanged
and monitor initialization returns `InvalidConfig`.

~~~cpp
#include <ScoutArpMonitor.h>

ScoutArpMonitor monitor;
ScoutArpWatch watch;

// Once, after network initialization. Save all MAC aliases of this subject.
ScoutResult start(const ScoutMacAddress &mac, const ScoutEndpoint &endpoint,
                  ScoutIpv4Address localIp) {
    watch.addAlias(mac);
    watch.seed({mac, endpoint.ipv4, localIp, endpoint.interfaceIndex});
    watch.confirm(endpoint.lastConfirmedAtMs);
    return monitor.init(Strata::Placement::PreferExternal);
}

// From one serialized worker every ScoutArpMonitor::PollIntervalMs.
ScoutResult poll() {
    return monitor.process(std::span<ScoutArpWatch>(&watch, 1));
}
~~~

All IPv4 values use network byte order. A watch with only aliases can learn an
address from the wire. Seed changes reset probe history. Supply newer trusted
timestamps from the registry via `confirm()` using the ESP timer millisecond
clock. Give each MAC alias to one watch only. Explicit aliases take precedence
over learned addresses. Pass the same watches between calls. Place larger
arrays in external memory and avoid concurrent mutation.

Read `watch.evidence()` after processing. `lastConfirmedAtMs` is monotonic.
A directed reply arms response tracking on that MAC, IPv4 and link.
`unansweredProbes` counts whole missed response windows. `peerReplied`
indicates recent independent reachability during retries on the same link.
Call `resetProbes()` when coverage is lost or the application has acted on
the evidence. This retains the address and requires another directed reply.

The monitor sends up to eight due probes per 125 ms pass in rotation.
Healthy targets use directed requests every two seconds. Retries mix
unicast and broadcast delivery at one-second intervals. A missing peer
reply can trigger one extra gateway request per affected link per pass.
A failed send, stalled caller or receive overflow cancels missed windows.
On `BufferTooSmall` the monitor still processes any fresh samples it kept.

There is one receive hook per lwIP stack. A second owner gets `Busy`.
Serialize initialization, processing and teardown. Call `deinit()` before
stopping ESP-NETIF. The monitor allocates its scheduler and two 64-sample
inboxes through Strata on initialization. The TCP/IP thread swaps inbox
ownership and forwards every input packet to lwIP. No packet pointers escape.
If teardown dispatch fails, the TCP/IP thread retains its own inbox safely
and the owner can retry teardown.

For a device with multiple verified MACs, call `addAlias()` for each one and
`remember()` with each additional destination. An address hint alone never
changes presence. After three seconds without confirmation Scout also checks
one alternate per second per watch, rotating between known destinations.
These checks have their own eight-probe budget per pass and never count as
misses. A live response makes the returning address the primary target.

`scoutLocalPeer(local, remote, out)` looks up the directly connected peer of
a local IPv4 connection for explicit enrollment. Supply the actual socket
addresses. Forwarded addresses and proxy connections are unsuitable. The
lookup excludes the gateway and requires an on-link mapping on a unique
local interface. It returns an address hint only, without confirming presence.

While a watch is unarmed, an RFC 5227 probe from a known MAC can suggest
a new DHCP destination before the next sweep. The proposed address cannot
replace an armed target or confirm arrival. A subsequent live observation
is still required.
