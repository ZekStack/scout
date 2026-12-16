#include "ScoutArpMonitor.h"
#include "internal/ScoutArpTransport.h"
#include <esp_timer.h>

#include <cassert>
#include <cstdio>

namespace {
using namespace scout_internal;
Strata::UniquePtr<ArpInbox> rx;
bool exchangeOk = true;
bool sendOk = true;
bool broadcast = false;
bool gateway = false;
size_t sent = 0;
size_t alternateSent = 0;
ScoutArpTarget alternateTarget{};
constexpr ScoutArpTarget phone{{{0x82, 1, 2, 3, 4, 5}}, {42}, {10}, 1};
constexpr ScoutArpTarget router{{{0x02, 0, 0, 0, 0, 1}}, {1}, {10}, 1};

void receive(ScoutArpTarget sender, bool reply = true) {
	rx->observations[rx->count++] = {arpNowMs, sender, reply};
}
} // namespace

namespace scout_internal {
ScoutStatus attachArpInbox(Strata::UniquePtr<ArpInbox> &inbox) {
	if (rx)
		return ScoutStatus::Busy;
	rx.swap(inbox);
	return ScoutStatus::Ok;
}
ScoutStatus detachArpInbox(Strata::UniquePtr<ArpInbox> &inbox) {
	rx.swap(inbox);
	return ScoutStatus::Ok;
}
bool exchangeArp(ArpExchange &batch) {
	if (!exchangeOk)
		return false;
	batch.inbox->count = 0;
	batch.inbox->overflow = false;
	batch.inbox.swap(rx);
	assert(batch.count <= ScoutArpMonitor::MaxProbesPerPass);
	assert(batch.alternateCount <= ScoutArpMonitor::MaxProbesPerPass);
	for (size_t i = 0; i < batch.alternateCount; ++i) {
		++alternateSent;
		alternateTarget = batch.alternates[i].target;
	}
	for (size_t i = 0; i < batch.count; ++i) {
		auto &probe = batch.probes[i];
		++sent;
		probe.sent = sendOk;
		broadcast |= probe.broadcast;
		gateway |= probe.checkGateway;
	}
	return true;
}
} // namespace scout_internal

int main() {
	ScoutArpMonitor monitor;
	assert(monitor.process({}).status == ScoutStatus::NotInitialized);
	for (int failAt = 1; failAt <= 3; ++failAt) {
		int attempts = 0;
		Strata::TestHooks::allowUnique = [&](Strata::Placement placement) {
			assert(placement == Strata::Placement::PreferExternal);
			return ++attempts != failAt;
		};
		assert(monitor.init().status == ScoutStatus::NoMemory && !rx);
	}
	Strata::TestHooks::allowUnique = {};
	assert(monitor.init());
	assert(monitor.init().status == ScoutStatus::AlreadyInitialized);
	ScoutArpMonitor second;
	assert(second.init().status == ScoutStatus::Busy);
	ScoutArpWatch watch;
	std::span watches(&watch, 1);
	auto tick = [&](uint64_t elapsed) {
		arpNowMs += elapsed;
		assert(monitor.process(watches));
	};
	assert(!watch.seed({}));
	assert(!watch.addAlias({}));
	assert(watch.addAlias(phone.mac));
	assert(watch.seed(phone));
	const auto &e = watch.evidence();
	tick(0);
	assert(sent == 1 && !broadcast && !e.lastConfirmedAtMs);
	// A cached destination and even a passive request cannot arm misses.
	receive(phone, false);
	tick(125);
	assert(e.lastConfirmedAtMs == 1000 && !e.directedReplySeen);
	for (int i = 0; i < 4; ++i)
		tick(2000);
	assert(!e.unansweredProbes);
	receive(phone);
	tick(125);
	assert(e.directedReplySeen);
	broadcast = false;
	tick(1875);
	assert(!broadcast);
	tick(999);
	assert(!e.unansweredProbes);
	tick(1);
	assert(e.unansweredProbes == 1);
	// Another interface, another subnet or a reused address cannot validate the link.
	for (auto bad :
	     {ScoutArpTarget{router.mac, {1}, {10}, 2},
	      ScoutArpTarget{router.mac, {1}, {11}, 1},
	      ScoutArpTarget{router.mac, phone.ipv4, {10}, 1}})
		receive(bad);
	tick(1000);
	assert(e.unansweredProbes == 2 && !e.peerReplied && gateway && broadcast);
	receive(router);
	tick(1000);
	assert(e.peerReplied && e.unansweredProbes == 3);
	receive(phone);
	tick(1000);
	assert(!e.unansweredProbes && !e.peerReplied);
	// A same-MAC DHCP move supersedes an in-flight old-address probe.
	auto moved = phone;
	moved.ipv4.value = 52;
	receive(moved, false);
	tick(1000);
	assert(e.target == moved && !e.directedReplySeen && !e.unansweredProbes);
	receive(moved);
	tick(125);
	for (int failure = 0; failure < 5; ++failure) {
		tick(2000);
		tick(1000);
		assert(e.unansweredProbes);
		switch (failure) {
		case 0:
			sendOk = false;
			tick(1000);
			sendOk = true;
			break;
		case 1:
			exchangeOk = false;
			assert(!monitor.process(watches));
			exchangeOk = true;
			break;
		case 2:
			rx->overflow = true;
			assert(!monitor.process(watches));
			break;
		case 3:
			tick(7000);
			break;
		case 4:
			watch.confirm(arpNowMs);
			break;
		}
		assert(!e.unansweredProbes && !e.peerReplied);
	}
	watch.resetProbes();
	assert(!e.directedReplySeen && e.target == moved);
	// A second Wi-Fi profile can return silently after the original profile
	// expires. Keep both probe destinations, but require a real matching reply.
	auto other = phone;
	other.mac.bytes[5] = 12;
	assert(!watch.remember(other));
	assert(watch.addAlias(other.mac) && watch.remember(other));
	assert(e.target == moved);
	const auto previous = e.lastConfirmedAtMs;
	for (size_t i = 0; i < 240; ++i)
		tick(125);
	assert(alternateSent && alternateTarget == other && e.lastConfirmedAtMs == previous);
	auto stranger = other;
	stranger.mac.bytes[5] = 15;
	receive(stranger);
	tick(125);
	assert(e.target == moved && e.lastConfirmedAtMs == previous);
	receive(other);
	tick(125);
	assert(e.target == other && e.directedReplySeen && !e.unansweredProbes);
	const auto resumed = e.lastConfirmedAtMs;
	tick(2000);
	tick(1000);
	assert(e.lastConfirmedAtMs == resumed && alternateTarget == moved);
	receive(moved);
	tick(125);
	assert(e.target == moved && !e.unansweredProbes && e.lastConfirmedAtMs > resumed);
	// A duplicate-address check cannot steal a live target or confirm arrival.
	auto proposed = moved;
	proposed.ipv4.value = 89;
	const auto last = e.lastConfirmedAtMs;
	rx->observations[rx->count++] = {arpNowMs, proposed, false, true};
	tick(125);
	assert(e.target == moved && e.lastConfirmedAtMs == last);
	watch.resetProbes();
	rx->observations[rx->count++] = {arpNowMs, proposed, false, true};
	tick(125);
	assert(e.target == proposed && e.lastConfirmedAtMs == last && !e.directedReplySeen);
	tick(125);
	receive(proposed);
	tick(125);
	assert(e.target == proposed && e.lastConfirmedAtMs > last && e.directedReplySeen);
	assert(monitor.deinit() && !rx);
	assert(second.init() && second.deinit());
	assert(monitor.init());

	// Exercise the real cursor and batch limit at full load. All 64 targets
	// receive four complete windows within five seconds of simultaneous loss.
	std::array<ScoutArpWatch, 64> all{};
	for (size_t i = 0; i < all.size(); ++i) {
		auto target = phone;
		target.ipv4.value = 100 + i;
		target.mac.bytes[5] = static_cast<uint8_t>(i);
		assert(all[i].seed(target));
		receive(target);
	}
	sent = 0;
	for (size_t i = 0; i < 40; ++i) {
		assert(monitor.process(all));
		arpNowMs += ScoutArpMonitor::PollIntervalMs;
	}
	assert(sent == 320);
	for (const auto &w : all)
		assert(w.evidence().unansweredProbes == 4);
	assert(monitor.deinit());
	puts("Scout ARP monitor tests passed");
}
