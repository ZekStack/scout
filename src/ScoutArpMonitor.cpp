#include "ScoutArpMonitor.h"
#include "internal/ScoutArpTransport.h"

#include <algorithm>
#include <esp_timer.h>
#include <limits>
#include <utility>

namespace {
uint64_t nowMs() {
	return static_cast<uint64_t>(esp_timer_get_time()) / 1000U;
}

bool validMac(const ScoutMacAddress &mac) {
	return mac.valid() && !(mac.bytes[0] & 1U);
}
bool validTarget(const ScoutArpTarget &target) {
	return validMac(target.mac) && target.ipv4.valid() && target.localIp.valid() &&
	       target.ipv4 != target.localIp && target.interfaceIndex;
}
} // namespace

struct ScoutArpMonitorImpl {
	scout_internal::ArpExchange batch{};
	size_t cursor = 0;
	size_t alternateCursor = 0;
	uint64_t lastPassAtMs = 0;
};

bool ScoutArpWatch::hasAlias(const ScoutMacAddress &mac) const {
	for (size_t i = 0; i < _aliasCount; ++i)
		if (_aliases[i].mac == mac)
			return true;
	return false;
}

bool ScoutArpWatch::addAlias(const ScoutMacAddress &mac) {
	if (!validMac(mac))
		return false;
	if (hasAlias(mac))
		return true;
	if (_aliasCount == _aliases.size())
		return false;
	_aliases[_aliasCount++].mac = mac;
	return true;
}

bool ScoutArpWatch::remember(const ScoutArpTarget &target) {
	if (!validTarget(target))
		return false;
	for (size_t i = 0; i < _aliasCount; ++i) {
		if (_aliases[i].mac == target.mac) {
			_aliases[i] = target;
			return true;
		}
	}
	return false;
}

bool ScoutArpWatch::seed(const ScoutArpTarget &target) {
	if (!validTarget(target))
		return false;
	(void)remember(target);
	if (_evidence.target == target)
		return true;
	_evidence.target = target;
	_evidence.lastProbeAtMs = 0;
	resetProbes();
	return true;
}

void ScoutArpWatch::confirm(uint64_t atMs) {
	if (atMs <= _evidence.lastConfirmedAtMs)
		return;
	_evidence.lastConfirmedAtMs = atMs;
	cancelAttempts();
}

void ScoutArpWatch::resetProbes() {
	_evidence.directedReplySeen = false;
	cancelAttempts();
}

void ScoutArpWatch::cancelAttempts() {
	_waiting = false;
	_peerAtMs = 0;
	_evidence.peerReplied = false;
	_evidence.unansweredProbes = 0;
}

ScoutArpMonitor::ScoutArpMonitor() = default;
ScoutArpMonitor::~ScoutArpMonitor() {
	(void)deinit();
}

ScoutResult ScoutArpMonitor::init(Strata::Placement placement) {
	if (_impl)
		return {ScoutStatus::AlreadyInitialized, "ARP monitor already initialized"};
	if (!Strata::validPlacement(placement))
		return {ScoutStatus::InvalidConfig, "invalid ARP monitor placement"};
	auto state = Strata::makeUnique<ScoutArpMonitorImpl>(placement);
	auto receiving = Strata::makeUnique<scout_internal::ArpInbox>(placement);
	if (state)
		state->batch.inbox = Strata::makeUnique<scout_internal::ArpInbox>(placement);
	if (!state || !state->batch.inbox || !receiving)
		return {ScoutStatus::NoMemory, "ARP monitor allocation failed"};
	const auto status = scout_internal::attachArpInbox(receiving);
	if (status != ScoutStatus::Ok)
		return {status, "ARP input hook unavailable or already in use"};
	_impl = std::move(state);
	return {};
}

ScoutResult ScoutArpMonitor::deinit() {
	if (!_impl)
		return {};
	Strata::UniquePtr<scout_internal::ArpInbox> receiving;
	const auto status = scout_internal::detachArpInbox(receiving);
	if (status != ScoutStatus::Ok)
		return {status, "ARP input hook detach failed"};
	_impl.reset();
	return {};
}

ScoutResult ScoutArpMonitor::process(std::span<ScoutArpWatch> watches) {
	if (!_impl)
		return {ScoutStatus::NotInitialized, "ARP monitor not initialized"};
	auto &batch = _impl->batch;
	const uint64_t now = nowMs();
	const bool gap = !_impl->lastPassAtMs || now < _impl->lastPassAtMs ||
	                 now - _impl->lastPassAtMs > ProbeIntervalMs;
	_impl->lastPassAtMs = now;
	for (auto &watch : watches) {
		auto &e = watch._evidence;
		if (gap || now < e.lastProbeAtMs || now - e.lastProbeAtMs > MaxGapMs)
			watch.cancelAttempts();
		e.peerReplied =
		    watch._peerAtMs && now >= watch._peerAtMs && now - watch._peerAtMs <= MaxGapMs;
	}

	batch.count = 0;
	for (size_t n = 0; n < watches.size() && batch.count < batch.probes.size(); ++n) {
		_impl->cursor %= watches.size();
		const size_t index = _impl->cursor++;
		auto &watch = watches[index];
		const auto &e = watch._evidence;
		const auto interval = watch._waiting ? ResponseWindowMs : ProbeIntervalMs;
		if (!e.target.ipv4.valid() ||
		    (e.lastProbeAtMs && (now < e.lastProbeAtMs || now - e.lastProbeAtMs < interval)))
			continue;
		batch.probes[batch.count++] = {
		    .target = e.target,
		    .watchIndex = index,
		    .broadcast = (watch._waiting || !e.directedReplySeen) && watch._alternate,
		    .checkGateway = e.unansweredProbes && !e.peerReplied,
		};
	}

	// While the primary is silent, rotate through other verified MACs.
	// These probes can only produce positive evidence. They never count
	// towards missed response windows on the primary.
	batch.alternateCount = 0;
	for (size_t n = 0; n < watches.size() && batch.alternateCount < batch.alternates.size(); ++n) {
		_impl->alternateCursor %= watches.size();
		const size_t index = _impl->alternateCursor++;
		auto &watch = watches[index];
		const auto &e = watch._evidence;
		if (watch._aliasCount < 2 ||
		    (e.lastConfirmedAtMs && now >= e.lastConfirmedAtMs &&
		     now - e.lastConfirmedAtMs < ProbeIntervalMs + ResponseWindowMs) ||
		    (watch._lastAlternateAtMs && now >= watch._lastAlternateAtMs &&
		     now - watch._lastAlternateAtMs < ResponseWindowMs))
			continue;
		for (size_t j = 0; j < watch._aliasCount; ++j) {
			if (watch._aliasCursor >= watch._aliasCount) {
				watch._aliasCursor = 0;
				watch._alternateBroadcast = !watch._alternateBroadcast;
			}
			const auto &target = watch._aliases[watch._aliasCursor++];
			if (!target.ipv4.valid() || target.mac == e.target.mac)
				continue;
			batch.alternates[batch.alternateCount++] = {
			    .target = target,
			    .watchIndex = index,
			    .broadcast = watch._alternateBroadcast,
			};
			watch._lastAlternateAtMs = now;
			break;
		}
	}

	if (!scout_internal::exchangeArp(batch)) {
		for (auto &watch : watches)
			watch.cancelAttempts();
		return {ScoutStatus::NetworkUnavailable, "ARP exchange failed"};
	}
	const uint64_t sentAt = nowMs();
	const auto &inbox = *batch.inbox;
	const bool loss =
	    inbox.overflow || (inbox.count && sentAt - inbox.observations[0].atMs > ProbeIntervalMs);
	if (loss)
		for (auto &watch : watches)
			watch.cancelAttempts();
	for (size_t i = 0; i < inbox.count; ++i) {
		const auto &sample = inbox.observations[i];
		if (!sample.atMs || sample.atMs > sentAt || sentAt - sample.atMs > ProbeIntervalMs)
			continue;
		const auto &sender = sample.sender;
		// Explicit aliases take precedence over a previously learned target.
		const bool explicitMatch = std::any_of(watches.begin(), watches.end(), [&](const auto &w) {
			return w.hasAlias(sender.mac);
		});
		for (auto &watch : watches) {
			auto &e = watch._evidence;
			if (explicitMatch ? watch.hasAlias(sender.mac) : e.target.mac == sender.mac) {
				if (sample.addressProbe) {
					if (!e.directedReplySeen && sample.atMs > e.lastConfirmedAtMs)
						(void)watch.seed(sender);
					continue;
				}
				if (sample.atMs < e.lastConfirmedAtMs || !watch.seed(sender))
					continue;
				watch.confirm(sample.atMs);
				e.directedReplySeen |= sample.directedReply;
			} else if (watch._waiting && e.unansweredProbes && sample.directedReply &&
			           sample.atMs >= e.lastProbeAtMs &&
			           sender.interfaceIndex == e.target.interfaceIndex &&
			           sender.localIp == e.target.localIp && sender.ipv4 != e.target.ipv4) {
				watch._peerAtMs = sample.atMs;
				e.peerReplied = true;
			}
		}
	}

	// Process the previous response window only after draining all frames
	// received before this send. A skipped target never accrues a miss.
	for (size_t i = 0; i < batch.count; ++i) {
		const auto &probe = batch.probes[i];
		auto &watch = watches[probe.watchIndex];
		auto &e = watch._evidence;
		if (e.target != probe.target)
			continue;
		if (!probe.sent || loss || sentAt - e.lastProbeAtMs > MaxGapMs)
			watch.cancelAttempts();
		if (watch._waiting && sentAt - e.lastProbeAtMs >= ResponseWindowMs &&
		    e.unansweredProbes < std::numeric_limits<uint32_t>::max())
			++e.unansweredProbes;
		watch._alternate = !watch._alternate;
		e.lastProbeAtMs = sentAt;
		watch._waiting = probe.sent && !loss && e.directedReplySeen;
	}
	return loss ? ScoutResult{ScoutStatus::BufferTooSmall, "ARP observations lost or delayed"}
	            : ScoutResult{};
}
