# Scout

> Current version: **v0.3.0**; required Strata release **v0.1.4**.

Scout is a continuous local-network discovery and observation library for ESP32.

Scout discovers devices on directly connected IPv4 networks, keeps a bounded MAC-keyed registry, enriches known devices through ICMP, mDNS/DNS-SD, SSDP/UPnP, optional NBNS/reverse DNS and application-provided OUI lookup, and exposes conservative physical-device identity relationships. Scout owns discovery and observation only; application-level online/offline policy belongs in the consuming application.

[![CI](https://github.com/ZekStack/scout/actions/workflows/ci.yml/badge.svg)](https://github.com/ZekStack/scout/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ZekStack/scout?sort=semver)](https://github.com/ZekStack/scout/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE.md)

## What's new in v0.3.0

The optional [targeted ARP monitor](docs/discovery.md#targeted-arp-monitor)
observes incoming ARP traffic and probes selected endpoints independently of
subnet sweeps. It reports confirmations, missed response windows and recent
peer replies. Applications choose their own departure thresholds.

## Why use Scout?

- **Flexible execution** - run Scout from its own background FreeRTOS task or drive the same scheduler from an application-owned task.
- **Public lwIP path** - active ARP requests and lookups run through ESP-NETIF's TCP/IP-context bridge instead of touching private lwIP ARP structures.
- **MAC-first identity** - devices are keyed by MAC address while IPv4/IPv6 aliases are tracked as per-interface endpoints.
- **Rich enrichment** - learns friendly names, hostnames, services, manufacturer/model data and stable protocol identifiers.
- **Conservative physical identity** - strong evidence can group multiple MAC identities without destructively merging their network records.
- **Bounded registry lifetime** - stale observations expire after the configurable `deviceMaxAgeMs`, and endpoint ownership is deduplicated across devices.
- **Coverage-aware** - reports when Scout can or cannot observe an eligible ARP-capable interface.
- **Bounded work** - device capacity, subnet size, ARP batch size, response wait, and scan cadence are explicit.
- **PSRAM-first** - Scout-owned movable storage and the Scout task stack prefer external memory by default.
- **Application-neutral** - Scout does not define online/offline thresholds, persistence, automation semantics, or Hitec-specific behavior.
- **Strata-owned runtime** - memory placement, task ownership, and synchronization use Strata.

## Install

Scout `0.3.0` requires Strata `v0.1.4`, C++20, and Arduino ESP32 core `3.3.9`. PlatformIO builds use the pinned PIOArduino platform below.

### PlatformIO

Install PIOArduino Core `6.1.19` and use its ESP32 platform `55.03.39`:

```sh
python -m pip install "pioarduino==6.1.19"
```

```ini
[env:esp32dev]
platform = https://github.com/pioarduino/platform-espressif32/releases/download/55.03.39/platform-espressif32.zip
board = esp32dev
framework = arduino

lib_deps =
  https://github.com/ZekStack/scout.git#v0.3.0
  https://github.com/ZekStack/strata.git#v0.1.4

build_flags =
  -std=gnu++20
build_unflags =
  -std=gnu++11
```

Scout pins Strata `v0.1.4` for the ESP-IDF/ESP32-P4 platform-detection compatibility fix.

For hybrid Arduino + ESP-IDF builds on ESP32-P4, CI uses PIOArduino Core `6.2.0` and ESP32 platform `55.03.312`. The hybrid smoke test uses `framework = arduino, espidf` and pins Strata `v0.1.4`.

### Arduino IDE

Scout and Strata are not published to Arduino Library Manager yet. Install Arduino ESP32 core `3.3.9` through Boards Manager, then install both repositories into your Arduino libraries folder:

```txt
Arduino/libraries/Scout
Arduino/libraries/Strata
```

## Quick start

Scout does not initialize Wi-Fi or Ethernet. Initialize the network interface in the application before expecting useful discovery results.

For simultaneous interfaces on ESP-IDF builds that use global DNS, applications can provide the
DNS server that is reachable from each interface:

```cpp
scout.setDnsServerLookup([](const char *interfaceKey, ScoutIpv4Address &server) {
    // Fill server.value in lwIP network byte order for this interface.
    return false;
});
```

```cpp
#include <Arduino.h>
#include <Scout.h>

Scout scout;

void setup() {
	Serial.begin(115200);

	scout.onEvent([](const ScoutEvent &event) {
		if (event.type != ScoutEventType::DeviceDiscovered || !event.hasDevice) {
			return;
		}

		Serial.printf(
		    "device observations=%u confirmedAt=%llu\n",
		    static_cast<unsigned>(event.device.observationCount),
		    static_cast<unsigned long long>(event.device.lastConfirmedAtMs)
		);
	});

	ScoutResult result = scout.init();
	if (!result) {
		Serial.println(result.message);
	}
}

void loop() {
	delay(1000);
}
```

## Execution model

Scout supports two execution modes.

`ScoutExecutionMode::BackgroundTask` is the default and preserves the original behavior: Scout
creates its own Strata-owned FreeRTOS task, schedules scans/providers, and invokes event callbacks
from that task.

`ScoutExecutionMode::CallerDriven` creates no Scout scheduler task. The application periodically
calls `process()` from the task that should own discovery work:

```cpp
ScoutConfig config;
config.execution.mode = ScoutExecutionMode::CallerDriven;
config.execution.workBudgetMs = 1000;

Scout scout;
scout.init(config);

void networkLoop() {
	for (;;) {
		scout.process();

		const uint32_t waitMs = scout.timeUntilNextWork();
		if (waitMs == UINT32_MAX) {
			vTaskDelay(pdMS_TO_TICKS(100));
		} else if (waitMs > 0) {
			vTaskDelay(pdMS_TO_TICKS(waitMs));
		}
	}
}
```

In caller-driven mode, callbacks execute synchronously in the task that calls `process()`.
`scanNow()` remains non-blocking in both modes: it queues an immediate scan, and the selected
execution owner performs it. Active ARP sweeps are incremental, and provider runs receive a
cooperative cancellation/deadline context so `process()` can yield between bounded pieces of
work and shutdown does not have to wait for complete provider rotations. ICMP, mDNS, SSDP, NBNS,
reverse-DNS and application OUI work preserve continuation state across budget yields; unfinished
work is scheduled immediately instead of waiting for the provider's normal interval. Provider
continuations are invalidated and restarted when the MAC/endpoint topology changes, so a cursor
never silently resumes against a reordered target list.

`workBudgetMs` is a caller-driven scheduler budget, not a hard real-time guarantee for
third-party/network APIs. The default is 1000 ms so the default SSDP response window can complete
in one call. Smaller budgets improve responsiveness, but synchronous ESP-IDF operations and
provider response windows may be sliced or shortened, so applications using very small budgets
should validate the discovery coverage they require. Scout keeps event snapshots in runtime-owned
storage, so caller-driven event delivery does not place multi-kilobyte `ScoutDeviceInfo` copies on
the caller task's stack. Application callback locals still belong to that task. BackgroundTask mode
preserves full configured provider runs while still honoring shutdown cancellation.

Execution mode is fixed for one initialization lifetime. To switch modes, call `deinit()`, update
the config, and call `init()` again.

## Memory model

Scout uses the shared ZekStack Strata memory-policy shape:

```cpp
ScoutConfig config;

// These are already the defaults.
config.memory.allocation = Strata::Placement::PreferExternal;
config.memory.taskStack = Strata::Placement::PreferExternal;
```

`memory.allocation` controls movable Scout-owned storage, including the compact device registry,
lazy rich-detail allocations, provider target tables, identity tables, UPnP scratch storage,
subnet target buffer, and ARP scratch buffers.

`memory.taskStack` controls the Scout background task stack and is ignored by CallerDriven mode.

The Scout runtime object itself is also created with `Strata::Placement::PreferExternal`. The shared deferred-cleanup task used for callback-safe destruction is created lazily only if that edge case occurs and has an external-preferred stack. `PreferExternal` uses external RAM when possible and falls back to internal memory according to Strata's placement contract. Safety-critical FreeRTOS control blocks remain internal when Strata requires it.

Diagnostics report both requested placement and observed regions:

```cpp
ScoutDiagnostics diag = scout.diagnostics();

Serial.println(Strata::toString(diag.allocationPlacement));
Serial.println(Strata::toString(diag.taskStackPlacement));
Serial.println(Strata::toString(diag.registryRegion));
Serial.println(Strata::toString(diag.taskStackRegion));
```

## Discovery model

Scout v0.1.2 starts with active ARP discovery.

For each eligible interface, Scout calculates the directly connected IPv4 subnet, rejects scans larger than `maxHostsPerSubnet`, and processes targets in small batches. Direct lwIP calls such as `etharp_request()`, `etharp_find_addr()`, and interface lookup execute through `esp_netif_tcpip_exec()` in the lwIP TCP/IP context.

Scout distinguishes two ARP observation sources:

- `ArpCache` - the same mapping already existed before Scout's active request.
- `ArpProbe` - the mapping appeared or changed during the active probe window.

A fresh `ArpProbe` observation advances `lastConfirmedAtMs`; a pre-existing ARP cache entry is useful discovery evidence but does not prove a fresh response. Fresh ICMP, direct mDNS/DNS-SD, SSDP and NBNS replies may also advance the confirmation timestamp, while reverse DNS and OUI enrichment do not.

After ARP establishes MAC/IP/interface truth, independently scheduled providers add ICMP
confirmation, direct mDNS reverse-PTR hostnames, DNS-SD names and services, SSDP/UPnP metadata,
optional NBNS/reverse-DNS names, IPv6 aliases, and OUI vendor information without changing
higher-level presence policy. Direct mDNS hostname lookup is independent of DNS-SD service
advertisement, so already-known endpoints can expose a `.local` hostname even when they publish
none of Scout's queried services. Provider
results are discarded if their captured `(interface, IPv4)` endpoint has since moved to another
MAC, and IP-only enrichment does not extend registry `lastSeenAtMs`. Bounded providers rotate
through targets/service types across runs instead of repeatedly starting from entry zero. Reverse
DNS uses Scout's bounded UDP PTR client against the DNS server configured on the endpoint's
ESP-NETIF; it does not rely on blocking `getnameinfo()`.

### Registry retention and deduplication

`deviceMaxAgeMs` controls registry retention, not presence state. The default is five minutes. A record expires when Scout has not observed it for that duration, based on `lastSeenAtMs`, and Scout emits `DeviceExpired` with the final device snapshot. For stable continuous discovery, configure the retention age to at least twice the normal scan interval; smaller values are valid but can intentionally produce expire/rediscover churn.

MAC address remains the device identity. Scout never merges two different MAC addresses merely because they used the same IPv4 address. Within the registry, a specific `(interface, IPv4)` endpoint has one current MAC owner; observing that endpoint on another MAC transfers the endpoint while retaining the older device record until its own retention period expires.

`lastConfirmedAtMs` remains separate from retention. Applications that need Online/Offline state should continue to apply their own presence policy above Scout.

## Coverage model

Coverage is separate from device observations.

Scout reports `CoverageLost` when no eligible interface is available or a scan of any eligible interface is skipped or fails. It reports `CoverageRestored` after every eligible interface completes a scan successfully. If more than Scout's bounded interface capacity are eligible, the known subset may still be scanned but the sweep is marked incomplete and cannot restore coverage. A skipped, failed, or truncated interface set gives the final `ScanCompleted` event a non-OK status. Every emitted `ScanStarted` has exactly one terminal `ScanCompleted` with the same `scanId`, including cancellation during shutdown.

A presence layer built on Scout should suppress offline inference while coverage is unavailable and revalidate known devices after coverage returns.

## Important notes

> [!IMPORTANT]
> Scout reports network observations, not application-level online/offline state.

- `scanNow()` schedules an immediate scan and returns; it does not block until the subnet sweep completes.
- In BackgroundTask mode, event callbacks run from the Scout task. In CallerDriven mode, they run from the task calling `process()`. Keep them short. Explicit `deinit()` from the active callback context returns `Busy`; destroying the `Scout` object from its callback is supported through lazy deferred cleanup on a separate Strata-owned task.
- Scout never retains lwIP `struct netif` or ARP-table pointers outside the TCP/IP-context callback.
- Large directly connected networks are skipped when their usable host count exceeds `maxHostsPerSubnet`.
- A device can have more than one IPv4 endpoint when it is observed through multiple local interfaces.
- Scout performs no persistence, port scanning, or heuristic device-type classification. OUI lookup is supported through an application-provided resolver so Scout does not ship a stale vendor database.
- Rich `ScoutDeviceDetails` snapshots are intentionally large; Scout allocates them lazily per enriched device, and applications should keep reusable snapshot buffers in PSRAM rather than on a small task stack.
- Failure to allocate a rich detail record does not discard the compact MAC registry entry; `enrichmentAllocationFailures` reports that pressure.
- `PreferExternal` is deliberately different from `RequireExternal`; smaller/non-PSRAM systems can still use the compact registry, but applications should tune enabled enrichment providers and capacities to their available internal memory.

## API overview

`ScoutIpv4Address::value` uses lwIP network byte order. Public zero-allocation
`scoutFormatIpv4()`, `scoutFormatIpv6()`, and `scoutFormatMac()` helpers format Scout address
types into caller-owned buffers without Arduino `String` allocation. Observation timestamps
(`*AtMs`) are monotonic milliseconds since boot from `esp_timer_get_time()`, not Unix timestamps;
zero means no active confirmation where applicable. A valid MAC absent from the registry returns
`ScoutStatus::NotFound`.

```cpp
ScoutConfig config;
config.scanIntervalMs = 60'000;
config.deviceMaxAgeMs = 5 * 60'000ULL;
config.maxDevices = 128;
config.maxHostsPerSubnet = 512;

Scout scout;

ScoutResult initResult = scout.init(config);
if (!initResult) {
	// Handle initResult.status.
}

scout.scanNow();

ScoutDeviceInfo device;
if (scout.deviceAt(0, device)) {
	// Consume one compact device snapshot.
}

// For a coherent full-registry view, keep a suitably sized ScoutDeviceInfo
// buffer outside a small task stack and pass it to snapshotDevices().

ScoutDiagnostics diag = scout.diagnostics();

for (size_t i = 0; i < scout.identityGroupCount(); ++i) {
	ScoutIdentityGroup group;
	ScoutPreferredName preferred;
	if (scout.identityGroupAt(i, group) && scout.preferredName(group, preferred)) {
		// preferred.value is selected across every current MAC member.
	}
}

scout.deinit();
```

## Examples

| Example                     | Description                                                                                |
| --------------------------- | ------------------------------------------------------------------------------------------ |
| `WiFiDiscovery`             | Connect a Wi-Fi-capable ESP32 and perform a real discovery scan after setting credentials. |
| `Basic`                     | Initialize Scout with an interface already started by the application.                     |
| `Events`                    | Observe scan, device, coverage, and error events.                                          |
| `Registry`                  | Enumerate the device registry, inspect endpoints, and look up a device by MAC address.     |
| `ManualScan`                | Disable the initial scan and explicitly request non-blocking scans with `scanNow()`.       |
| `CallerDriven`              | Run Scout from an application-owned task without creating the normal Scout scheduler task. |
| `Diagnostics`               | Inspect scan counters, ARP statistics, memory placement, and task-stack diagnostics.       |
| `MultiInterface`            | Inspect devices observed through multiple eligible ESP-NETIF interfaces.                   |
| `EnrichedDiscovery`         | Inspect preferred names, vendor/manufacturer/model data and discovered services.           |
| `IdentityGroups`            | Inspect strong physical-device groups and their MAC-level members.                         |
| `NetworkDeviceManagerStyle` | Project Scout data into the simple fields a non-technical device UI would consume.         |

For a first scan on a Wi-Fi-capable board, set the credentials in `examples/WiFiDiscovery/WiFiDiscovery.ino` and start with:

```txt
examples/WiFiDiscovery
```

The other sketches expect the application to start a Wi-Fi or Ethernet interface before Scout scans.

## Testing

Scout includes host-side regression tests for platform-independent discovery logic and runtime lifecycle behavior. The suite covers IPv4 target generation, registry aging and deduplication, endpoint reassignment, terminal scan events, callback destruction, public configuration defaults, and bounded endpoint handling.

Run the host suite with:

```sh
bash tests/host/run.sh
```

CI runs the host suite with address and undefined-behavior sanitizers before the ESP32 example build matrix.

## Documentation

| Document                                       | Description                                                         |
| ---------------------------------------------- | ------------------------------------------------------------------- |
| [`docs/architecture.md`](docs/architecture.md) | Responsibility boundaries, task ownership, identity, and coverage.  |
| [`docs/discovery.md`](docs/discovery.md)       | ARP scan flow and observation semantics.                            |
| [`docs/memory.md`](docs/memory.md)             | Strata integration and external-memory policy.                      |
| [`docs/enrichment.md`](docs/enrichment.md)     | ICMP, mDNS, SSDP/UPnP, OUI, NBNS, DNS and metadata freshness.       |
| [`docs/identity.md`](docs/identity.md)         | Physical-device relations, confidence and non-destructive grouping. |

## Compatibility

| Item          | Support                                                                    |
| ------------- | -------------------------------------------------------------------------- |
| Framework     | Arduino ESP32                                                              |
| Platform      | PIOArduino ESP32 platform `55.03.39`                                       |
| Language      | C++20                                                                      |
| Network layer | ESP-NETIF and public lwIP ARP APIs                                         |
| Memory policy | `PreferExternal` by default for Scout-owned movable storage and task stack |
| Dependencies  | Strata `v0.1.4` compatibility fix                                          |
| Exceptions    | Not used for Scout public error handling                                   |
| Status        | `0.3.0`                                                                    |

## License

MIT - see [`LICENSE.md`](LICENSE.md).

## ZekStack

Part of the ZekStack ESP32 library stack.
