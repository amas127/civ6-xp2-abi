// Multi-TU ODR test (TU 1): includes all 5 headers in forward order and verifies
// identical inline constexpr object identities, ABI checksums, and runtime hashes
// across translation units with zero static constructors/destructors or TLS.
#include "civ6_xp2_abi/CivHash.h"
#include "civ6_xp2_abi/GameCoreXP2Abi.h"
#include "civ6_xp2_abi/GameCoreXP2Offsets.h"
#include "civ6_xp2_abi/GameCoreXP2HostAbi.h"
#include "civ6_xp2_abi/GameCoreXP2Rvas.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>

namespace civ6_xp2_abi_odr_test {

const void* Tu2GameBuildVersionAddr() noexcept;
const void* Tu2GameCurrentTurnAddr() noexcept;
const void* Tu2OffGameCurrentTurnAddr() noexcept;
const void* Tu2HashChooseTechAddr() noexcept;
const void* Tu2GuidEngineUtility1AAddr() noexcept;
const void* Tu2ContextVtblLoadAddr() noexcept;
const void* Tu2RvaGameInstanceEditAddr() noexcept;
const void* Tu2RvaVtblMemoryOStreamAddr() noexcept;
const void* Tu2RvaVtblResPlayerTargetAddr() noexcept;
const void* Tu2OffResTargetTypePlayerAddr() noexcept;
const void* Tu2Crc32TablesAddr() noexcept;
uint32_t Tu2RuntimeHashCstr(const char* str) noexcept;
uint32_t Tu2RuntimeHashSized(const char* str, std::size_t len) noexcept;
uint32_t Tu2RuntimeHashBytes(const uint8_t* data, std::size_t len) noexcept;
uint64_t Tu2AbiChecksum() noexcept;

}  // namespace civ6_xp2_abi_odr_test

namespace {

int Check(bool cond, const char* msg) noexcept {
    if (!cond) {
        std::fprintf(stderr, "ODR FAIL: %s\n", msg);
        return 1;
    }
    return 0;
}

uint64_t Tu1AbiChecksum() noexcept {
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

}  // namespace

int main() {
    using namespace civ6_xp2_abi_odr_test;
    int failures = 0;

    // 1. ODR identity of inline constexpr objects across translation units.
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::kGameBuildVersion) == Tu2GameBuildVersionAddr(),
                      "kGameBuildVersion ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::game::kCurrentTurn) == Tu2GameCurrentTurnAddr(),
                      "game::kCurrentTurn ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::offsets::kOffGameCurrentTurn) == Tu2OffGameCurrentTurnAddr(),
                      "offsets::kOffGameCurrentTurn ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::offsets::kHashPlayerOpChooseTech) == Tu2HashChooseTechAddr(),
                      "offsets::kHashPlayerOpChooseTech ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::host::kGuidEngineUtility1A) == Tu2GuidEngineUtility1AAddr(),
                      "host::kGuidEngineUtility1A ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::host::context_vtbl::kLoad) == Tu2ContextVtblLoadAddr(),
                      "host::context_vtbl::kLoad ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::rva::kGameInstanceEdit) == Tu2RvaGameInstanceEditAddr(),
                      "rva::kGameInstanceEdit ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::rva::kVtblMemoryOStream) == Tu2RvaVtblMemoryOStreamAddr(),
                      "rva::kVtblMemoryOStream ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::rva::kVtblResPlayerTarget) == Tu2RvaVtblResPlayerTargetAddr(),
                      "rva::kVtblResPlayerTarget ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::offsets::kResTargetTypePlayer) == Tu2OffResTargetTypePlayerAddr(),
                      "offsets::kResTargetTypePlayer ODR address mismatch");
    failures += Check(static_cast<const void*>(&civ6_xp2_abi::detail::kCrc32Tables) == Tu2Crc32TablesAddr(),
                      "detail::kCrc32Tables ODR address mismatch");

    // 2. Identical struct/constant/offset/RVA/host-ABI checksum across TUs.
    failures += Check(Tu1AbiChecksum() == Tu2AbiChecksum(), "cross-TU ABI checksum mismatch");

    // 3. Identical runtime hash behavior across TUs.
    const char* volatile checkStr = "123456789";
    const char* volatile researchStr = "RESEARCH";
    const uint8_t sampleBytes[] = {0x31u, 0x32u, 0x33u, 0x34u, 0x35u, 0x36u, 0x37u, 0x38u, 0x39u};

    failures += Check(civ6_xp2_abi::MakeHashRuntime(checkStr) == 0x340BC6D9u, "TU1 MakeHashRuntime(\"123456789\")");
    failures += Check(Tu2RuntimeHashCstr(checkStr) == 0x340BC6D9u, "TU2 MakeHashRuntime(\"123456789\")");
    failures += Check(civ6_xp2_abi::MakeHash(researchStr, 8u) == civ6_xp2_abi::offsets::kHashPlayerOpChooseTech,
                      "TU1 MakeHash(\"RESEARCH\", 8)");
    failures += Check(Tu2RuntimeHashSized(researchStr, 8u) == civ6_xp2_abi::offsets::kHashPlayerOpChooseTech,
                      "TU2 MakeHash(\"RESEARCH\", 8)");
    failures += Check(civ6_xp2_abi::MakeHashBytes(sampleBytes, sizeof(sampleBytes)) ==
                          Tu2RuntimeHashBytes(sampleBytes, sizeof(sampleBytes)),
                      "cross-TU MakeHashBytes mismatch");

    if (failures == 0) {
        std::printf("civ6_xp2_abi multi-TU ODR tests passed\n");
    }
    return failures == 0 ? 0 : 1;
}
