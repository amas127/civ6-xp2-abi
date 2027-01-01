// Multi-TU ODR test (TU 2): includes all 5 headers in reverse order and exposes
// addresses of inline constexpr constants plus runtime hash / ABI checks.
#include "civ6_xp2_abi/GameCoreXP2Rvas.h"
#include "civ6_xp2_abi/GameCoreXP2HostAbi.h"
#include "civ6_xp2_abi/GameCoreXP2Offsets.h"
#include "civ6_xp2_abi/GameCoreXP2Abi.h"
#include "civ6_xp2_abi/CivHash.h"

#include <cstddef>
#include <cstdint>

namespace civ6_xp2_abi_odr_test {

const void* Tu2GameBuildVersionAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::kGameBuildVersion);
}

const void* Tu2GameCurrentTurnAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::game::kCurrentTurn);
}

const void* Tu2OffGameCurrentTurnAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::offsets::kOffGameCurrentTurn);
}

const void* Tu2HashChooseTechAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::offsets::kHashPlayerOpChooseTech);
}

const void* Tu2GuidEngineUtility1AAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::host::kGuidEngineUtility1A);
}

const void* Tu2ContextVtblLoadAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::host::context_vtbl::kLoad);
}

const void* Tu2RvaGameInstanceEditAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::rva::kGameInstanceEdit);
}

const void* Tu2RvaVtblMemoryOStreamAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::rva::kVtblMemoryOStream);
}

const void* Tu2RvaVtblResPlayerTargetAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::rva::kVtblResPlayerTarget);
}

const void* Tu2OffResTargetTypePlayerAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::offsets::kResTargetTypePlayer);
}

const void* Tu2Crc32TablesAddr() noexcept {
    return static_cast<const void*>(&civ6_xp2_abi::detail::kCrc32Tables);
}

uint32_t Tu2RuntimeHashCstr(const char* str) noexcept {
    return civ6_xp2_abi::MakeHashRuntime(str);
}

uint32_t Tu2RuntimeHashSized(const char* str, std::size_t len) noexcept {
    return civ6_xp2_abi::MakeHash(str, len);
}

uint32_t Tu2RuntimeHashBytes(const uint8_t* data, std::size_t len) noexcept {
    return civ6_xp2_abi::MakeHashBytes(data, len);
}

uint64_t Tu2AbiChecksum() noexcept {
    civ6_xp2_abi::ComponentID cid{};
    civ6_xp2_abi::TypedVariant tv{};
    civ6_xp2_abi::UnitInitializationParameters uip{};
    civ6_xp2_abi::TradeRouteRaw tr{};
    civ6_xp2_abi::host::MemoryBuffer mb{};
    civ6_xp2_abi::host::StreamReadRequest req{};
    civ6_xp2_abi::host::TempHeap heap{};

    uint64_t acc = 0u;
    acc ^= static_cast<uint64_t>(civ6_xp2_abi::kMaxPlayers);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::game::kCurrentTurn);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::offsets::kOffCityBuildQueue);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::offsets::kHashPlayerOpChooseTech);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::host::kGuidEngineUtility1A.data1);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::host::context_vtbl::kQueueMessage);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::host::ostream_vtbl::kSlotCount);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::rva::kGameInstanceEdit);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::rva::kVtblMemoryOStream);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(civ6_xp2_abi::rva::kVtblResPlayerTarget);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(sizeof(cid) + sizeof(tv) + sizeof(uip) + sizeof(tr) +
                                                      sizeof(mb) + sizeof(req) + sizeof(heap));
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(tv.type);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(uip.cityId.componentType);
    acc = (acc * 1315423911u) ^ static_cast<uint64_t>(req.start);
    return acc;
}

}  // namespace civ6_xp2_abi_odr_test
