#include "civ6_xp2_abi/CivHash.h"
#include "civ6_xp2_abi/GameCoreXP2Abi.h"
#include "civ6_xp2_abi/GameCoreXP2Offsets.h"
#include "civ6_xp2_abi/GameCoreXP2Rvas.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>

namespace {

// Independent bit-by-bit IEEE 802.3 CRC-32 reference (init 0xFFFFFFFF, poly 0xEDB88320, no final XOR).
uint32_t ReferenceCrc32NoFinalXor(const uint8_t* data, std::size_t len) noexcept {
    if (!data) return 0u;
    uint32_t crc = 0xFFFFFFFFu;
    for (std::size_t i = 0u; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc;
}

// Compile-time POD & layout contract checks.
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::ComponentID>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::ComponentID>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::ComponentID>);
static_assert(sizeof(civ6_xp2_abi::ComponentID) == 8u);
static_assert(offsetof(civ6_xp2_abi::ComponentID, playerId) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::ComponentID, componentType) == 0x02u);
static_assert(offsetof(civ6_xp2_abi::ComponentID, id) == 0x04u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::PlotCoord>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::PlotCoord>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::PlotCoord>);
static_assert(sizeof(civ6_xp2_abi::PlotCoord) == 8u);
static_assert(offsetof(civ6_xp2_abi::PlotCoord, x) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::PlotCoord, y) == 0x04u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::TypesVecHeader>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::TypesVecHeader>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::TypesVecHeader>);
static_assert(sizeof(civ6_xp2_abi::TypesVecHeader) == 24u);
static_assert(offsetof(civ6_xp2_abi::TypesVecHeader, data) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::TypesVecHeader, cap) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::TypesVecHeader, pad0) == 0x0Cu);
static_assert(offsetof(civ6_xp2_abi::TypesVecHeader, size) == 0x10u);
static_assert(offsetof(civ6_xp2_abi::TypesVecHeader, pad1) == 0x14u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::EastlVecHeader>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::EastlVecHeader>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::EastlVecHeader>);
static_assert(sizeof(civ6_xp2_abi::EastlVecHeader) == 32u);
static_assert(offsetof(civ6_xp2_abi::EastlVecHeader, begin) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::EastlVecHeader, end) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::EastlVecHeader, cap) == 0x10u);
static_assert(offsetof(civ6_xp2_abi::EastlVecHeader, alloc) == 0x18u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::DefCollectionRaw>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::DefCollectionRaw>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::DefCollectionRaw>);
static_assert(sizeof(civ6_xp2_abi::DefCollectionRaw) == 40u);
static_assert(offsetof(civ6_xp2_abi::DefCollectionRaw, idxBegin) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::DefCollectionRaw, idxEnd) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::DefCollectionRaw, idxCap) == 0x10u);
static_assert(offsetof(civ6_xp2_abi::DefCollectionRaw, hashBegin) == 0x18u);
static_assert(offsetof(civ6_xp2_abi::DefCollectionRaw, hashEnd) == 0x20u);

// Offset consistency invariants.
static_assert(civ6_xp2_abi::game::kCurrentTurn == 0x0C0u);
static_assert(civ6_xp2_abi::map::kWidth == 0x028u);
static_assert(civ6_xp2_abi::map::kHeight == 0x02Cu);
static_assert(civ6_xp2_abi::map::kPlotCount == 0x030u);
static_assert(civ6_xp2_abi::map::kPlotsData == 0x1A8u);
static_assert(civ6_xp2_abi::plot::kStride == 0x050u);
static_assert(civ6_xp2_abi::plot::kX == 0x028u);
static_assert(civ6_xp2_abi::plot::kY == 0x02Au);
static_assert(civ6_xp2_abi::plot::kAttrHandle == 0x04Eu);
static_assert(civ6_xp2_abi::plot::kVtGetCityAttrs == 0x30u);
static_assert(civ6_xp2_abi::city_attr::kCityId == 0x00Cu);
static_assert(civ6_xp2_abi::city_attr::kDistrictId == 0x010u);
static_assert(civ6_xp2_abi::city_attr::kOwner == 0x01Cu);
static_assert(civ6_xp2_abi::city_attr::kPoolStride == 0x028u);
static_assert(civ6_xp2_abi::city_attr::kPoolDataOff == 0x008u);
static_assert(civ6_xp2_abi::player::kId == 0x0D8u);
static_assert(civ6_xp2_abi::player::kUnits == 0x6C8u);
static_assert(civ6_xp2_abi::player::kCities == 0x6D0u);
static_assert(civ6_xp2_abi::player::kDistricts == 0x6E8u);
static_assert(civ6_xp2_abi::player::kCulture == 0x6F0u);
static_assert(civ6_xp2_abi::player::kStats == 0x710u);
static_assert(civ6_xp2_abi::player::kTechs == 0x718u);
static_assert(civ6_xp2_abi::player::kListHead == 0x0D0u);
static_assert(civ6_xp2_abi::player::kListNext == 0x010u);
static_assert(civ6_xp2_abi::player::kHasTechArr == 0x138u);
static_assert(civ6_xp2_abi::player::kHasTechCount == 0x148u);
static_assert(civ6_xp2_abi::player::kHasCivicArr == 0x358u);
static_assert(civ6_xp2_abi::player::kHasCivicCount == 0x368u);
static_assert(civ6_xp2_abi::city::kId == 0x0A8u);
static_assert(civ6_xp2_abi::city::kX == 0x0C0u);
static_assert(civ6_xp2_abi::city::kY == 0x0C4u);
static_assert(civ6_xp2_abi::city::kOwner == 0x0D8u);
static_assert(civ6_xp2_abi::city::kDistricts == 0xB58u);
static_assert(civ6_xp2_abi::city::kBuildings == 0xCB0u);
static_assert(civ6_xp2_abi::city::kBuildQueue == 0x10D0u);
static_assert(civ6_xp2_abi::city::kPower == 0x1848u);
static_assert(civ6_xp2_abi::district::kType == 0x0F0u);
static_assert(civ6_xp2_abi::district::kComplete == 0x3F8u);
static_assert(civ6_xp2_abi::unit::kId == 0x0B0u);
static_assert(civ6_xp2_abi::unit::kType == 0x0C8u);
static_assert(civ6_xp2_abi::unit::kFormation == 0x4A8u);
static_assert(civ6_xp2_abi::congress::kMaxPlayers == 64u);
static_assert(civ6_xp2_abi::congress::kResChoices == 0x004u);
static_assert(civ6_xp2_abi::congress::kResVotes == 0x104u);
static_assert(civ6_xp2_abi::congress::kResWinPlayer == 0x204u);
static_assert(civ6_xp2_abi::congress::kResTargetPtr == 0x208u);
static_assert(civ6_xp2_abi::congress::kTargetChosenArr == 0x00Cu);
static_assert(civ6_xp2_abi::congress::kTargetPossBase == 0x110u);
static_assert(civ6_xp2_abi::congress::kTargetPossStride == 24u);
static_assert(civ6_xp2_abi::congress::kVtblGetChosenSlot == 43u);
static_assert(civ6_xp2_abi::congress::kPmAliveBegin == 0xFA0u);
static_assert(civ6_xp2_abi::congress::kPmAliveEnd == 0xFA8u);
static_assert(civ6_xp2_abi::lowland::kVecBegin == 0x038u);
static_assert(civ6_xp2_abi::lowland::kVecEnd == 0x040u);
static_assert(civ6_xp2_abi::lowland::kStride == 0x020u);
static_assert(civ6_xp2_abi::lowland::kType == 0x000u);
static_assert(civ6_xp2_abi::lowland::kPlotIdx == 0x004u);
static_assert(civ6_xp2_abi::lowland::kFlooded == 0x01Au);
static_assert(civ6_xp2_abi::lowland::kSubmerged == 0x01Bu);
static_assert(civ6_xp2_abi::lowland::kProtected == 0x01Cu);

static_assert(civ6_xp2_abi::kComponentTypeInvalid == 0u);
static_assert(civ6_xp2_abi::kComponentTypeUnit == 1u);
static_assert(civ6_xp2_abi::kComponentTypeCity == 2u);
static_assert(civ6_xp2_abi::kComponentTypeDistrict == 3u);

// Compile-time hash verification.
constexpr uint32_t kHashEmpty = civ6_xp2_abi::MakeHash("");
constexpr uint32_t kHashCheck = civ6_xp2_abi::MakeHash("123456789");
constexpr uint32_t kHashNull  = civ6_xp2_abi::MakeHash(nullptr);
static_assert(kHashEmpty == 0xFFFFFFFFu);
static_assert(kHashCheck == 0x340BC6D9u);
static_assert(kHashNull == 0u);

// Verify all promoted precomputed kHash* constants in GameCoreXP2Offsets.h match MakeHash(...).
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpMoveGreatWork == civ6_xp2_abi::MakeHash("MOVE_GREAT_WORK"));
static_assert(civ6_xp2_abi::offsets::kHashParamPlayerOne == civ6_xp2_abi::MakeHash("PARAM_PLAYER_ONE"));
static_assert(civ6_xp2_abi::offsets::kHashParamCitySrc == civ6_xp2_abi::MakeHash("PARAM_CITY_SRC"));
static_assert(civ6_xp2_abi::offsets::kHashParamCityDest == civ6_xp2_abi::MakeHash("PARAM_CITY_DEST"));
static_assert(civ6_xp2_abi::offsets::kHashParamBuildingSrc == civ6_xp2_abi::MakeHash("PARAM_BUILDING_SRC"));
static_assert(civ6_xp2_abi::offsets::kHashParamBuildingDest == civ6_xp2_abi::MakeHash("PARAM_BUILDING_DEST"));
static_assert(civ6_xp2_abi::offsets::kHashParamGreatWorkIndex == civ6_xp2_abi::MakeHash("PARAM_GREAT_WORK_INDEX"));
static_assert(civ6_xp2_abi::offsets::kHashParamSlot == civ6_xp2_abi::MakeHash("PARAM_SLOT"));
static_assert(civ6_xp2_abi::offsets::kHashParamWmdType == civ6_xp2_abi::MakeHash("PARAM_WMD_TYPE"));
static_assert(civ6_xp2_abi::offsets::kHashParamWmd0Type == civ6_xp2_abi::MakeHash("PARAM_WMD0_TYPE"));
static_assert(civ6_xp2_abi::offsets::kHashGwObjArtifact == civ6_xp2_abi::MakeHash("GREATWORKOBJECT_ARTIFACT"));
static_assert(civ6_xp2_abi::offsets::kHashGwObjHero == civ6_xp2_abi::MakeHash("GREATWORKOBJECT_HERO"));
static_assert(civ6_xp2_abi::offsets::kHashParamInsertMode == civ6_xp2_abi::MakeHash("PARAM_INSERT_MODE"));
static_assert(civ6_xp2_abi::offsets::kHashValExclusive == civ6_xp2_abi::MakeHash("VALUE_EXCLUSIVE"));
static_assert(civ6_xp2_abi::offsets::kHashValPrepend == civ6_xp2_abi::MakeHash("VALUE_PREPEND"));
static_assert(civ6_xp2_abi::offsets::kHashValAppend == civ6_xp2_abi::MakeHash("VALUE_APPEND"));
static_assert(civ6_xp2_abi::offsets::kHashValInsertAt == civ6_xp2_abi::MakeHash("VALUE_INSERT_AT"));
static_assert(civ6_xp2_abi::offsets::kHashValPopFront == civ6_xp2_abi::MakeHash("VALUE_POP_FRONT"));
static_assert(civ6_xp2_abi::offsets::kHashValPopBack == civ6_xp2_abi::MakeHash("VALUE_POP_BACK"));
static_assert(civ6_xp2_abi::offsets::kHashValRemoveAt == civ6_xp2_abi::MakeHash("VALUE_REMOVE_AT"));
static_assert(civ6_xp2_abi::offsets::kHashValReplaceAt == civ6_xp2_abi::MakeHash("VALUE_REPLACE_AT"));
static_assert(civ6_xp2_abi::offsets::kHashValSwap == civ6_xp2_abi::MakeHash("VALUE_SWAP"));
static_assert(civ6_xp2_abi::offsets::kHashValMoveTo == civ6_xp2_abi::MakeHash("VALUE_MOVE_TO"));
static_assert(civ6_xp2_abi::offsets::kHashValClear == civ6_xp2_abi::MakeHash("VALUE_CLEAR"));

// Verify single-source-of-truth offset aliases between GameCoreXP2Offsets.h and GameCoreXP2Abi.h.
static_assert(civ6_xp2_abi::offsets::kOffGameCurrentTurn == civ6_xp2_abi::game::kCurrentTurn);
static_assert(civ6_xp2_abi::offsets::kOffMapWidth == civ6_xp2_abi::map::kWidth);
static_assert(civ6_xp2_abi::offsets::kOffMapHeight == civ6_xp2_abi::map::kHeight);
static_assert(civ6_xp2_abi::offsets::kOffMapPlotsData == civ6_xp2_abi::map::kPlotsData);
static_assert(civ6_xp2_abi::offsets::kPlotStride == civ6_xp2_abi::plot::kStride);
static_assert(civ6_xp2_abi::offsets::kOffPlotX == civ6_xp2_abi::plot::kX);
static_assert(civ6_xp2_abi::offsets::kOffPlotY == civ6_xp2_abi::plot::kY);
static_assert(civ6_xp2_abi::offsets::kOffCityAttrCityId == civ6_xp2_abi::city_attr::kCityId);
static_assert(civ6_xp2_abi::offsets::kOffCityAttrOwner == civ6_xp2_abi::city_attr::kOwner);
static_assert(civ6_xp2_abi::offsets::kOffPlayerId == civ6_xp2_abi::player::kId);
static_assert(civ6_xp2_abi::offsets::kOffUnitMilitaryForm == civ6_xp2_abi::unit::kFormation);
static_assert(civ6_xp2_abi::offsets::kOffDistrictType == civ6_xp2_abi::district::kType);
static_assert(civ6_xp2_abi::offsets::kOffCityBuildings == civ6_xp2_abi::city::kBuildings);
static_assert(civ6_xp2_abi::offsets::kOffCityGreatWorks == civ6_xp2_abi::city::kBuildings);
static_assert(civ6_xp2_abi::offsets::kOffCityPower == civ6_xp2_abi::city::kPower);
static_assert(civ6_xp2_abi::offsets::kOffResVotes == civ6_xp2_abi::congress::kResVotes);
static_assert(civ6_xp2_abi::offsets::kOffLowlandProtected == civ6_xp2_abi::lowland::kProtected);
static_assert(civ6_xp2_abi::offsets::kComponentTypeCity == civ6_xp2_abi::kComponentTypeCity);

// Spot-check promoted RVA constants in civ6_xp2_abi::rva.
static_assert(civ6_xp2_abi::rva::kGameInstanceEdit == 0x951580u);
static_assert(civ6_xp2_abi::rva::kGlobalsEditMap == 0x044D40u);
static_assert(civ6_xp2_abi::rva::kVtblFAutoVarCityPower == 0x9CA228u);
static_assert(civ6_xp2_abi::rva::kVtblResTargetBase == 0x9F6A00u);
static_assert(civ6_xp2_abi::rva::kVtblResPlayerTarget == 0x9F78B0u);
static_assert(civ6_xp2_abi::rva::kGuidPlayerSubject == 0xA9A628u);
static_assert(civ6_xp2_abi::rva::kGlobalParamsPtr == 0xB8AA70u);

int Check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        return 1;
    }
    return 0;
}

}  // namespace

int main() {
    int failures = 0;

    // 1. Metadata & defaults
    failures += Check(std::strcmp(civ6_xp2_abi::kTestedBuildVersion, "1.0.12.74") == 0,
                      "kTestedBuildVersion == 1.0.12.74");
    civ6_xp2_abi::ComponentID cid{};
    failures += Check(cid.playerId == -1 && cid.componentType == 0u && cid.id == -1,
                      "ComponentID default values");
    civ6_xp2_abi::PlotCoord coord{};
    failures += Check(coord.x == -1 && coord.y == -1, "PlotCoord default values");

    // 2. Nullptr & standard vectors (runtime paths)
    const char* volatile nullPtr = nullptr;
    const uint8_t* volatile nullBytes = nullptr;
    failures += Check(civ6_xp2_abi::MakeHash(nullPtr) == 0u, "MakeHash(nullptr) runtime");
    failures += Check(civ6_xp2_abi::MakeHashRuntime(nullPtr) == 0u, "MakeHashRuntime(nullptr)");
    failures += Check(civ6_xp2_abi::MakeHash(nullPtr, 5u) == 0u, "MakeHash(nullptr, 5) runtime");
    failures += Check(civ6_xp2_abi::MakeHashBytes(nullBytes, 0u) == 0u, "MakeHashBytes(nullptr, 0)");
    failures += Check(civ6_xp2_abi::MakeHashBytes(nullBytes, 16u) == 0u, "MakeHashBytes(nullptr, 16)");

    const char* volatile emptyStr = "";
    const char* volatile checkStr = "123456789";
    failures += Check(civ6_xp2_abi::MakeHash(emptyStr) == 0xFFFFFFFFu, "MakeHash(\"\") runtime");
    failures += Check(civ6_xp2_abi::MakeHashRuntime(emptyStr) == 0xFFFFFFFFu, "MakeHashRuntime(\"\")");
    failures += Check(civ6_xp2_abi::MakeHash(checkStr) == 0x340BC6D9u, "MakeHash(\"123456789\") runtime");
    failures += Check(civ6_xp2_abi::MakeHashRuntime(checkStr) == 0x340BC6D9u, "MakeHashRuntime(\"123456789\")");

    // 3. Bit-exact Slicing-by-8 vs bit-by-bit reference across lengths 0..64 and unaligned offsets
    uint8_t rawBuf[80];
    char strBuf[80];
    for (std::size_t i = 0u; i < sizeof(rawBuf); ++i) {
        rawBuf[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xFFu);
        // Non-NUL printable ASCII for C-string checks
        strBuf[i] = static_cast<char>(33u + ((i * 37u + 11u) % 90u));
    }

    for (std::size_t align = 0u; align < 8u; ++align) {
        for (std::size_t len = 0u; len <= 64u; ++len) {
            const uint8_t* bytes = rawBuf + align;
            const uint32_t expectedRaw = ReferenceCrc32NoFinalXor(bytes, len);
            const uint32_t actualBytes = civ6_xp2_abi::MakeHashBytes(bytes, len);
            if (actualBytes != expectedRaw) {
                std::fprintf(stderr, "FAIL: MakeHashBytes mismatch align=%zu len=%zu got=0x%08X exp=0x%08X\n",
                             align, len, actualBytes, expectedRaw);
                ++failures;
            }

            char tmp[80];
            std::memcpy(tmp + align, strBuf + align, len);
            tmp[align + len] = '\0';
            const char* cstr = tmp + align;
            const uint32_t expectedStr =
                ReferenceCrc32NoFinalXor(reinterpret_cast<const uint8_t*>(cstr), len);
            const uint32_t actualCstr = civ6_xp2_abi::MakeHash(cstr);
            const uint32_t actualRt   = civ6_xp2_abi::MakeHashRuntime(cstr);
            const uint32_t actualLen  = civ6_xp2_abi::MakeHash(cstr, len);
            if (actualCstr != expectedStr || actualRt != expectedStr || actualLen != expectedStr) {
                std::fprintf(stderr,
                             "FAIL: MakeHash(cstr) mismatch align=%zu len=%zu cstr=0x%08X rt=0x%08X len=0x%08X exp=0x%08X\n",
                             align, len, actualCstr, actualRt, actualLen, expectedStr);
                ++failures;
            }
        }
    }

    if (failures == 0) {
        std::printf("civ6_xp2_abi tests passed (C++%ld, lengths 0..64 x 8 alignments)\n",
                    static_cast<long>(__cplusplus));
    }
    return failures == 0 ? 0 : 1;
}
