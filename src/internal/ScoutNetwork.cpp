#include "ScoutNetwork.h"
#include "ScoutArpTransport.h"

#include <algorithm>
#include <cstring>

#include <esp_netif.h>
#include <esp_netif_net_stack.h>
#include <esp_timer.h>

extern "C" {
#include <lwip/etharp.h>
#include <lwip/netif.h>
#include <lwip/prot/iana.h>
#include <netif/ethernet.h>
}

// Resolved by GNU ld only when the application opts in to wrapping etharp_input.
extern "C" void __real_etharp_input(pbuf *, netif *) __attribute__((weak));

namespace scout_internal {
namespace {

struct CollectContext {
	InterfaceSnapshot *out = nullptr;
	size_t capacity = 0;
	size_t count = 0;
	bool truncated = false;
};

struct LookupContext {
	uint8_t interfaceIndex = 0;
	const uint32_t *ipv4Addresses = nullptr;
	size_t count = 0;
	ArpMapping *out = nullptr;
};

struct RequestContext {
	uint8_t interfaceIndex = 0;
	const uint32_t *ipv4Addresses = nullptr;
	size_t count = 0;
	ArpRequestStats stats{};
};

struct netif *findNetif(uint8_t index) {
	if (index == NETIF_NO_INDEX) {
		return nullptr;
	}
	return netif_get_by_index(index);
}

ScoutInterfaceType classifyInterface(const char *key) {
	if (key == nullptr) {
		return ScoutInterfaceType::Unknown;
	}
	if (std::strstr(key, "WIFI_STA") != nullptr) {
		return ScoutInterfaceType::WifiStation;
	}
	if (std::strstr(key, "WIFI_AP") != nullptr) {
		return ScoutInterfaceType::WifiAccessPoint;
	}
	if (std::strstr(key, "ETH") != nullptr) {
		return ScoutInterfaceType::Ethernet;
	}
	return ScoutInterfaceType::Custom;
}

bool isEligible(struct netif *netif) {
	if (netif == nullptr) {
		return false;
	}
	if (!netif_is_up(netif) || !netif_is_link_up(netif)) {
		return false;
	}
	if ((netif->flags & NETIF_FLAG_ETHARP) == 0) {
		return false;
	}
	if (ip4_addr_isany_val(*netif_ip4_addr(netif))) {
		return false;
	}
	if (ip4_addr_isany_val(*netif_ip4_netmask(netif))) {
		return false;
	}
	return true;
}

// Only lwIP's TCP/IP context touches this owner. Swapping the two PSRAM
// inboxes transfers complete batches without retaining pbuf or application pointers.
Strata::UniquePtr<ArpInbox> incoming;

esp_err_t attachTcpip(void *context) {
	if (incoming)
		return ESP_ERR_INVALID_STATE;
	incoming.swap(*static_cast<Strata::UniquePtr<ArpInbox> *>(context));
	return ESP_OK;
}

esp_err_t detachTcpip(void *context) {
	incoming.swap(*static_cast<Strata::UniquePtr<ArpInbox> *>(context));
	return ESP_OK;
}

bool onLink(netif *iface, const ip4_addr_t &address) {
	return isEligible(iface) && iface->hwaddr_len == 6 && !ip4_addr_isany_val(address) &&
	       !ip4_addr_ismulticast(&address) && !ip4_addr_isbroadcast(&address, iface) &&
	       !ip4_addr_isloopback(&address) && !ip4_addr_eq(&address, netif_ip4_addr(iface)) &&
	       ip4_addr_netcmp(&address, netif_ip4_addr(iface), netif_ip4_netmask(iface));
}

void observe(const pbuf *packet, netif *iface) {
	if (!incoming || !packet || packet->len < SIZEOF_ETHARP_HDR)
		return;
	const auto &header = *static_cast<const etharp_hdr *>(packet->payload);
	if (header.hwtype != PP_HTONS(LWIP_IANA_HWTYPE_ETHERNET) ||
	    header.proto != PP_HTONS(ETHTYPE_IP) || header.hwlen != 6 || header.protolen != 4 ||
	    (header.opcode != PP_HTONS(ARP_REQUEST) && header.opcode != PP_HTONS(ARP_REPLY)))
		return;
	ip4_addr_t sender{};
	IPADDR_WORDALIGNED_COPY_TO_IP4_ADDR_T(&sender, &header.sipaddr);
	// RFC 5227 probes precede assignment. Use the proposed address as a
	// destination hint only, never as proof that the sender owns it.
	const bool addressProbe = ip4_addr_isany_val(sender) && header.opcode == PP_HTONS(ARP_REQUEST);
	if (addressProbe)
		IPADDR_WORDALIGNED_COPY_TO_IP4_ADDR_T(&sender, &header.dipaddr);
	const auto *mac = header.shwaddr.addr;
	if (!onLink(iface, sender) || (mac[0] & 1u) || std::memcmp(mac, iface->hwaddr, 6) == 0 ||
	    std::memcmp(mac, ethzero.addr, 6) == 0)
		return;
	const bool reply = header.opcode == PP_HTONS(ARP_REPLY);
	if (reply && (std::memcmp(&header.dipaddr, netif_ip4_addr(iface), 4) != 0 ||
	              std::memcmp(header.dhwaddr.addr, iface->hwaddr, 6) != 0))
		return;

	if (incoming->count == incoming->observations.size()) {
		incoming->overflow = true;
		return;
	}
	auto &sample = incoming->observations[incoming->count++];
	sample.atMs = static_cast<uint64_t>(esp_timer_get_time()) / 1000u;
	sample.sender.ipv4.value = sender.addr;
	sample.sender.localIp.value = netif_ip4_addr(iface)->addr;
	sample.sender.interfaceIndex = netif_get_index(iface);
	std::memcpy(sample.sender.mac.bytes, mac, 6);
	sample.directedReply = reply;
	sample.addressProbe = addressProbe;
}

// Wi-Fi APs can buffer unicast frames for sleeping stations while suppressing
// broadcasts. Use the same ARP request format as lwIP's unicast cache refresh,
// and propagate the link driver's actual send result to the monitor.
bool sendProbe(netif *iface, const ArpProbe &probe, const ip4_addr_t &address) {
	auto *packet = pbuf_alloc(PBUF_LINK, SIZEOF_ETHARP_HDR, PBUF_RAM);
	if (!packet)
		return false;
	auto &header = *static_cast<etharp_hdr *>(packet->payload);
	header.hwtype = PP_HTONS(LWIP_IANA_HWTYPE_ETHERNET);
	header.proto = PP_HTONS(ETHTYPE_IP);
	header.hwlen = 6;
	header.protolen = 4;
	header.opcode = PP_HTONS(ARP_REQUEST);
	std::memcpy(header.shwaddr.addr, iface->hwaddr, 6);
	header.dhwaddr = ethzero;
	IPADDR_WORDALIGNED_COPY_FROM_IP4_ADDR_T(&header.sipaddr, netif_ip4_addr(iface));
	IPADDR_WORDALIGNED_COPY_FROM_IP4_ADDR_T(&header.dipaddr, &address);
	eth_addr destination{};
	std::memcpy(destination.addr, probe.target.mac.bytes, 6);
	const auto *dst = probe.broadcast || ip4_addr_islinklocal(netif_ip4_addr(iface)) ? &ethbroadcast
	                                                                                 : &destination;
	const err_t status = ethernet_output(iface, packet, &header.shwaddr, dst, ETHTYPE_ARP);
	pbuf_free(packet);
	return status == ERR_OK;
}

bool sendOnLink(ArpProbe &probe, netif *iface) {
	const ip4_addr_t address{probe.target.ipv4.value};
	return onLink(iface, address) && netif_ip4_addr(iface)->addr == probe.target.localIp.value &&
	       sendProbe(iface, probe, address);
}

esp_err_t exchangeTcpip(void *context) {
	auto &batch = *static_cast<ArpExchange *>(context);
	if (!incoming)
		return ESP_ERR_INVALID_STATE;
	batch.inbox->count = 0;
	batch.inbox->overflow = false;
	incoming.swap(batch.inbox);
	for (size_t i = 0; i < batch.count; ++i) {
		auto &probe = batch.probes[i];
		const auto &target = probe.target;
		auto *iface = findNetif(target.interfaceIndex);
		const ip4_addr_t address{target.ipv4.value};
		probe.sent = sendOnLink(probe, iface);
		if (!probe.sent || !probe.checkGateway)
			continue;
		const auto *gateway = netif_ip4_gw(iface);
		if (!onLink(iface, *gateway) || gateway->addr == address.addr)
			continue;
		// At most one extra gateway request per interface in this batch.
		(void)etharp_request(iface, gateway);
		for (size_t j = i + 1; j < batch.count; ++j)
			if (batch.probes[j].target.interfaceIndex == target.interfaceIndex)
				batch.probes[j].checkGateway = false;
	}
	for (size_t i = 0; i < batch.alternateCount; ++i) {
		auto &probe = batch.alternates[i];
		probe.sent = sendOnLink(probe, findNetif(probe.target.interfaceIndex));
	}
	return ESP_OK;
}

esp_err_t resolvePeerTcpip(void *context) {
	auto &target = *static_cast<ScoutArpTarget *>(context);
	const ip4_addr_t address{target.ipv4.value};
	esp_netif_t *network = nullptr;
	while ((network = esp_netif_next_unsafe(network)) != nullptr) {
		auto *iface = static_cast<struct netif *>(esp_netif_get_netif_impl(network));
		if (!onLink(iface, address) || netif_ip4_addr(iface)->addr != target.localIp.value)
			continue;
		if (target.interfaceIndex || netif_ip4_gw(iface)->addr == address.addr)
			return ESP_ERR_INVALID_STATE;
		struct eth_addr *mac = nullptr;
		const ip4_addr_t *cached = nullptr;
		if (etharp_find_addr(iface, &address, &mac, &cached) < 0 || !mac || !cached ||
		    cached->addr != address.addr || (mac->addr[0] & 1u) ||
		    std::memcmp(mac->addr, iface->hwaddr, 6) == 0)
			return ESP_ERR_NOT_FOUND;
		std::memcpy(target.mac.bytes, mac->addr, 6);
		target.interfaceIndex = netif_get_index(iface);
	}
	return target.interfaceIndex && target.mac.valid() ? ESP_OK : ESP_ERR_NOT_FOUND;
}

esp_err_t collectInterfacesTcpip(void *rawContext) {
	auto *context = static_cast<CollectContext *>(rawContext);
	if (context == nullptr || context->out == nullptr || context->capacity == 0) {
		return ESP_ERR_INVALID_ARG;
	}

	context->count = 0;
	esp_netif_t *espNetif = nullptr;
	while ((espNetif = esp_netif_next_unsafe(espNetif)) != nullptr) {
		auto *lwipNetif = static_cast<struct netif *>(esp_netif_get_netif_impl(espNetif));
		if (!isEligible(lwipNetif)) {
			continue;
		}
		if (context->count >= context->capacity) {
			context->truncated = true;
			break;
		}

		auto &snapshot = context->out[context->count++];
		snapshot = {};
		snapshot.index = netif_get_index(lwipNetif);
		snapshot.ipv4 = netif_ip4_addr(lwipNetif)->addr;
		snapshot.netmask = netif_ip4_netmask(lwipNetif)->addr;

		const char *key = esp_netif_get_ifkey(espNetif);
		if (key != nullptr) {
			std::strncpy(snapshot.key, key, sizeof(snapshot.key) - 1);
			snapshot.key[sizeof(snapshot.key) - 1] = '\0';
		}
		snapshot.type = classifyInterface(key);

		char name[NETIF_NAMESIZE] = {0};
		if (netif_index_to_name(snapshot.index, name) != nullptr) {
			std::strncpy(snapshot.name, name, sizeof(snapshot.name) - 1);
			snapshot.name[sizeof(snapshot.name) - 1] = '\0';
		}
	}

	return ESP_OK;
}

esp_err_t lookupArpTcpip(void *rawContext) {
	auto *context = static_cast<LookupContext *>(rawContext);
	if (context == nullptr || context->ipv4Addresses == nullptr || context->out == nullptr) {
		return ESP_ERR_INVALID_ARG;
	}

	auto *lwipNetif = findNetif(context->interfaceIndex);
	if (!isEligible(lwipNetif)) {
		return ESP_ERR_NOT_FOUND;
	}

	for (size_t i = 0; i < context->count; ++i) {
		context->out[i] = {};

		ip4_addr_t address{};
		address.addr = context->ipv4Addresses[i];

		struct eth_addr *ethernetAddress = nullptr;
		const ip4_addr_t *cachedAddress = nullptr;
		if (etharp_find_addr(lwipNetif, &address, &ethernetAddress, &cachedAddress) < 0 ||
		    ethernetAddress == nullptr) {
			continue;
		}

		context->out[i].found = true;
		std::memcpy(context->out[i].mac, ethernetAddress->addr, sizeof(context->out[i].mac));
	}

	return ESP_OK;
}

esp_err_t requestArpTcpip(void *rawContext) {
	auto *context = static_cast<RequestContext *>(rawContext);
	if (context == nullptr || context->ipv4Addresses == nullptr) {
		return ESP_ERR_INVALID_ARG;
	}

	auto *lwipNetif = findNetif(context->interfaceIndex);
	if (!isEligible(lwipNetif)) {
		return ESP_ERR_NOT_FOUND;
	}

	context->stats = {};
	for (size_t i = 0; i < context->count; ++i) {
		ip4_addr_t address{};
		address.addr = context->ipv4Addresses[i];

		if (etharp_request(lwipNetif, &address) == ERR_OK) {
			context->stats.sent++;
		} else {
			context->stats.failed++;
		}
	}

	return ESP_OK;
}

} // namespace

esp_err_t
collectInterfaces(InterfaceSnapshot *out, size_t capacity, size_t &count, bool *truncated) {
	CollectContext context{
	    .out = out,
	    .capacity = capacity,
	};

	const esp_err_t result = esp_netif_tcpip_exec(&collectInterfacesTcpip, &context);
	count = result == ESP_OK ? context.count : 0;
	if (truncated != nullptr) {
		*truncated = result == ESP_OK && context.truncated;
	}
	if (result == ESP_OK && out != nullptr && count > 1) {
		std::sort(
		    out,
		    out + count,
		    [](const InterfaceSnapshot &left, const InterfaceSnapshot &right) {
			    const int keyOrder = std::strcmp(left.key, right.key);
			    if (keyOrder != 0) {
				    return keyOrder < 0;
			    }
			    if (left.ipv4 != right.ipv4) {
				    return left.ipv4 < right.ipv4;
			    }
			    return left.index < right.index;
		    }
		);
	}
	return result;
}

esp_err_t lookupArpMappings(
    uint8_t interfaceIndex, const uint32_t *ipv4Addresses, size_t count, ArpMapping *out
) {
	if (count == 0) {
		return ESP_OK;
	}

	LookupContext context{
	    .interfaceIndex = interfaceIndex,
	    .ipv4Addresses = ipv4Addresses,
	    .count = count,
	    .out = out,
	};
	return esp_netif_tcpip_exec(&lookupArpTcpip, &context);
}

esp_err_t requestArp(
    uint8_t interfaceIndex, const uint32_t *ipv4Addresses, size_t count, ArpRequestStats &stats
) {
	if (count == 0) {
		stats = {};
		return ESP_OK;
	}

	RequestContext context{
	    .interfaceIndex = interfaceIndex,
	    .ipv4Addresses = ipv4Addresses,
	    .count = count,
	};
	const esp_err_t result = esp_netif_tcpip_exec(&requestArpTcpip, &context);
	stats = context.stats;
	return result;
}

size_t recommendedArpBatchSize(size_t requested) {
	if (requested == 0) {
		return 1;
	}
	const size_t tableSize = static_cast<size_t>(ARP_TABLE_SIZE);
	return std::max<size_t>(1, std::min(requested, tableSize));
}

ScoutStatus attachArpInbox(Strata::UniquePtr<ArpInbox> &inbox) {
	if (!__real_etharp_input)
		return ScoutStatus::InvalidConfig;
	const auto result = esp_netif_tcpip_exec(attachTcpip, &inbox);
	if (result == ESP_ERR_INVALID_STATE)
		return ScoutStatus::Busy;
	return result == ESP_OK ? ScoutStatus::Ok : ScoutStatus::NetworkUnavailable;
}

ScoutStatus detachArpInbox(Strata::UniquePtr<ArpInbox> &inbox) {
	return esp_netif_tcpip_exec(detachTcpip, &inbox) == ESP_OK ? ScoutStatus::Ok
	                                                           : ScoutStatus::NetworkUnavailable;
}

bool exchangeArp(ArpExchange &batch) {
	return esp_netif_tcpip_exec(exchangeTcpip, &batch) == ESP_OK;
}

} // namespace scout_internal

extern "C" void __wrap_etharp_input(pbuf *packet, netif *iface) {
	scout_internal::observe(packet, iface);
	__real_etharp_input(packet, iface);
}

bool scoutLocalPeer(ScoutIpv4Address local, ScoutIpv4Address remote, ScoutArpTarget &out) {
	out = {};
	ScoutArpTarget target{.ipv4 = remote, .localIp = local};
	if (esp_netif_tcpip_exec(&scout_internal::resolvePeerTcpip, &target) != ESP_OK)
		return false;
	out = target;
	return true;
}
