#pragma once

#include "../ScoutArpMonitor.h"

namespace scout_internal {
struct ArpObservation {
	uint64_t atMs = 0;
	ScoutArpTarget sender{};
	bool directedReply = false;
	bool addressProbe = false;
};

struct ArpInbox {
	std::array<ArpObservation, 64> observations{};
	size_t count = 0;
	bool overflow = false;
};

struct ArpProbe {
	ScoutArpTarget target{};
	size_t watchIndex = 0;
	bool broadcast = false;
	bool checkGateway = false;
	bool sent = false;
};

struct ArpExchange {
	Strata::UniquePtr<ArpInbox> inbox;
	std::array<ArpProbe, ScoutArpMonitor::MaxProbesPerPass> probes{};
	size_t count = 0;
	// Separate budget so secondary addresses cannot delay primary deadlines.
	std::array<ArpProbe, ScoutArpMonitor::MaxProbesPerPass> alternates{};
	size_t alternateCount = 0;
};

ScoutStatus attachArpInbox(Strata::UniquePtr<ArpInbox> &inbox);
ScoutStatus detachArpInbox(Strata::UniquePtr<ArpInbox> &inbox);
bool exchangeArp(ArpExchange &batch);
} // namespace scout_internal
