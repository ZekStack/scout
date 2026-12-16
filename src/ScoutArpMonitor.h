#pragma once

#include "Scout.h"

#include <array>
#include <span>

struct ScoutArpTarget {
	ScoutMacAddress mac{};
	ScoutIpv4Address ipv4{};
	ScoutIpv4Address localIp{};
	uint8_t interfaceIndex = 0;

	bool operator==(const ScoutArpTarget &) const = default;
};

// Resolve a direct local TCP peer for explicit enrollment. The mapping is a
// destination hint only. It must never be treated as presence evidence.
bool scoutLocalPeer(ScoutIpv4Address local, ScoutIpv4Address remote, ScoutArpTarget &out);

struct ScoutArpEvidence {
	ScoutArpTarget target{};
	uint64_t lastConfirmedAtMs = 0;
	uint64_t lastProbeAtMs = 0;
	uint32_t unansweredProbes = 0;
	bool directedReplySeen = false;
	bool peerReplied = false;
};

// One caller-owned watch per logical device. Keep large arrays in external memory.
// Seed addresses are hints only. New confirmations invalidate outstanding misses.
class ScoutArpWatch {
  public:
	bool addAlias(const ScoutMacAddress &mac);
	bool seed(const ScoutArpTarget &target);
	// Keep an alternate destination for an explicit alias without displacing
	// the active target or changing its response history.
	bool remember(const ScoutArpTarget &target);
	void confirm(uint64_t atMs);
	// Discard outstanding probes and require another directed reply before
	// counting misses again. Address hints and positive evidence survive.
	void resetProbes();
	const ScoutArpEvidence &evidence() const {
		return _evidence;
	}

  private:
	friend class ScoutArpMonitor;
	bool hasAlias(const ScoutMacAddress &mac) const;
	void cancelAttempts();

	ScoutArpEvidence _evidence{};
	std::array<ScoutArpTarget, SCOUT_MAX_IDENTITY_GROUP_MEMBERS> _aliases{};
	size_t _aliasCursor = 0;
	uint64_t _lastAlternateAtMs = 0;
	size_t _aliasCount = 0;
	uint64_t _peerAtMs = 0;
	bool _waiting = false;
	bool _alternate = false;
	bool _alternateBroadcast = false;
};

struct ScoutArpMonitorImpl;

// Optional, caller-driven, single consumer. Link with -Wl,--wrap=etharp_input.
// Serialize all calls, including destruction. No monitor task is created.
class ScoutArpMonitor {
  public:
	static constexpr size_t MaxProbesPerPass = 8;
	static constexpr uint32_t PollIntervalMs = 125;
	static constexpr uint32_t ResponseWindowMs = 1000;
	static constexpr uint32_t ProbeIntervalMs = 2000;
	static constexpr uint32_t MaxGapMs = 6000;

	ScoutArpMonitor();
	~ScoutArpMonitor();
	ScoutArpMonitor(const ScoutArpMonitor &) = delete;
	ScoutArpMonitor &operator=(const ScoutArpMonitor &) = delete;

	ScoutResult init(Strata::Placement placement = Strata::Placement::PreferExternal);
	ScoutResult deinit();
	ScoutResult process(std::span<ScoutArpWatch> watches);

  private:
	Strata::UniquePtr<ScoutArpMonitorImpl> _impl;
};
