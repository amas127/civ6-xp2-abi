#include "civ6_xp2_abi/CivHash.h"
#include "civ6_xp2_abi/GameCoreXP2Abi.h"
#include "civ6_xp2_abi/GameCoreXP2HostAbi.h"
#include "civ6_xp2_abi/GameCoreXP2Offsets.h"
#include "civ6_xp2_abi/GameCoreXP2Rvas.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <type_traits>

namespace {

#if defined(_MSVC_LANG)
constexpr long kCppStandard = static_cast<long>(_MSVC_LANG);
#else
constexpr long kCppStandard = static_cast<long>(__cplusplus);
#endif
static_assert(kCppStandard >= 202002L, "civ6_xp2_abi requires C++20 or newer");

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
static_assert(alignof(civ6_xp2_abi::ComponentID) == 8u);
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

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::PlayerCityId>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::PlayerCityId>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::PlayerCityId>);
static_assert(sizeof(civ6_xp2_abi::PlayerCityId) == 8u);
static_assert(offsetof(civ6_xp2_abi::PlayerCityId, playerId) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::PlayerCityId, pad) == 0x02u);
static_assert(offsetof(civ6_xp2_abi::PlayerCityId, cityId) == 0x04u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::TypedVariant>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::TypedVariant>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::TypedVariant>);
static_assert(sizeof(civ6_xp2_abi::TypedVariant) == 24u);
static_assert(offsetof(civ6_xp2_abi::TypedVariant, type) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::TypedVariant, modifiers) == 0x02u);
static_assert(offsetof(civ6_xp2_abi::TypedVariant, pad) == 0x04u);
static_assert(offsetof(civ6_xp2_abi::TypedVariant, val) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::TypedVariant, flags) == 0x10u);
static_assert(civ6_xp2_abi::kTypedVariantTypeInt32 == 2u);
static_assert(civ6_xp2_abi::kTypedVariantTypeUInt32 == 3u);
static_assert(civ6_xp2_abi::kTypedVariantArrayBit == 29u);
static_assert(civ6_xp2_abi::kTypedVariantFlagsArrayMask == 0x20000000u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::TrackedValue>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::TrackedValue>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::TrackedValue>);
static_assert(sizeof(civ6_xp2_abi::TrackedValue) == 20u);
static_assert(offsetof(civ6_xp2_abi::TrackedValue, hasMin) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::TrackedValue, minFp) == 0x04u);
static_assert(offsetof(civ6_xp2_abi::TrackedValue, hasMax) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::TrackedValue, maxFp) == 0x0Cu);
static_assert(offsetof(civ6_xp2_abi::TrackedValue, valFp) == 0x10u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::MsvcRefCountBaseHeader>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::MsvcRefCountBaseHeader>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::MsvcRefCountBaseHeader>);
static_assert(sizeof(civ6_xp2_abi::MsvcRefCountBaseHeader) == 16u);
static_assert(offsetof(civ6_xp2_abi::MsvcRefCountBaseHeader, vtable) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::MsvcRefCountBaseHeader, uses) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::MsvcRefCountBaseHeader, weaks) == 0x0Cu);
static_assert(civ6_xp2_abi::kRefCountVtblDestroySlot == 0u);
static_assert(civ6_xp2_abi::kRefCountVtblDeleteThisSlot == 1u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::VisibilityLayerRaw>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::VisibilityLayerRaw>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::VisibilityLayerRaw>);
static_assert(sizeof(civ6_xp2_abi::VisibilityLayerRaw) == 24u);
static_assert(offsetof(civ6_xp2_abi::VisibilityLayerRaw, count) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::VisibilityLayerRaw, vals) == 0x10u);
static_assert(civ6_xp2_abi::visibility_layer::kCount == 0x008u);
static_assert(civ6_xp2_abi::visibility_layer::kVals == 0x010u);

// UnitInitializationParameters: non-zero sentinel defaults (NOT is_trivial_v in C++20).
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::UnitInitializationParameters>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::UnitInitializationParameters>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::UnitInitializationParameters>);
static_assert(sizeof(civ6_xp2_abi::UnitInitializationParameters) == 32u);
static_assert(alignof(civ6_xp2_abi::UnitInitializationParameters) == 8u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, templateType) == 0x00u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, unitType) == 0x04u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, unitId) == 0x08u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, formationId) == 0x0Cu);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, cityId) == 0x10u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, doNotName) == 0x18u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, startsLevied) == 0x19u);
static_assert(offsetof(civ6_xp2_abi::UnitInitializationParameters, pad) == 0x1Au);
constexpr civ6_xp2_abi::UnitInitializationParameters kDefaultUnitInitParams{};
static_assert(kDefaultUnitInitParams.templateType == -1);
static_assert(kDefaultUnitInitParams.unitType == -1);
static_assert(kDefaultUnitInitParams.unitId == -1);
static_assert(kDefaultUnitInitParams.formationId == -1);
static_assert(kDefaultUnitInitParams.cityId.playerId == -1);
static_assert(kDefaultUnitInitParams.cityId.componentType == civ6_xp2_abi::kComponentTypeCity);
static_assert(kDefaultUnitInitParams.cityId.id == -1);
static_assert(kDefaultUnitInitParams.doNotName == 0u);
static_assert(kDefaultUnitInitParams.startsLevied == 0u);

static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::TradeRouteRaw>);
static_assert(std::is_standard_layout_v<civ6_xp2_abi::TradeRouteRaw>);
static_assert(std::is_trivially_destructible_v<civ6_xp2_abi::TradeRouteRaw>);
static_assert(sizeof(civ6_xp2_abi::TradeRouteRaw) == 0x70u);
static_assert(sizeof(civ6_xp2_abi::TradeRouteRaw) == civ6_xp2_abi::offsets::kTradeRouteStride);
static_assert(alignof(civ6_xp2_abi::TradeRouteRaw) == 8u);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, id) == civ6_xp2_abi::offsets::kOffTradeRouteId);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, startTurn) == civ6_xp2_abi::offsets::kOffTradeRouteStartTurn);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, traderUnit) == civ6_xp2_abi::offsets::kOffTradeRouteTraderUnit);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, traderUnit) + offsetof(civ6_xp2_abi::ComponentID, id) ==
              civ6_xp2_abi::offsets::kOffTradeRouteTraderUnitId);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, origin) == civ6_xp2_abi::offsets::kOffTradeRouteOrigin);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, destination) == civ6_xp2_abi::offsets::kOffTradeRouteDestination);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, resourceType) == civ6_xp2_abi::offsets::kOffTradeRouteResourceType);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, resourceQuantity) == civ6_xp2_abi::offsets::kOffTradeRouteResourceQty);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, originYields) == civ6_xp2_abi::offsets::kOffTradeRouteOriginYields);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, destinationYields) == civ6_xp2_abi::offsets::kOffTradeRouteDestYields);
static_assert(offsetof(civ6_xp2_abi::TradeRouteRaw, finalizing) == civ6_xp2_abi::offsets::kOffTradeRouteFinalizing);

// Verify portable calling convention macro compiles cleanly in function pointer typedefs.
using TestAbiFn = int32_t (CIV6_XP2_ABI_CALL*)(const void*);
static_assert(sizeof(TestAbiFn) == 8u);

// Engine-wide constants.
static_assert(civ6_xp2_abi::kMaxPlayers == 64u);
static_assert(civ6_xp2_abi::kMaxNormalPlayers == 62);
static_assert(civ6_xp2_abi::kFreeCityPlayerId == 62);
static_assert(civ6_xp2_abi::kBarbarianPlayerId == 63);
static_assert(civ6_xp2_abi::kFixedPointShift == 8);
static_assert(civ6_xp2_abi::kFixedPointScale == 256.0f);
static_assert(civ6_xp2_abi::kBuildQueueCapacity == 8);
static_assert(civ6_xp2_abi::kMaxDiploVisLevel == 4);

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
static_assert(civ6_xp2_abi::city_attr::kWorkingCityId == 0x008u);
static_assert(civ6_xp2_abi::city_attr::kCityId == 0x00Cu);
static_assert(civ6_xp2_abi::city_attr::kDistrictId == 0x010u);
static_assert(civ6_xp2_abi::city_attr::kValidDomains == 0x014u);
static_assert(civ6_xp2_abi::city_attr::kOwner == 0x01Cu);
static_assert(civ6_xp2_abi::city_attr::kWonderType == 0x01Eu);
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
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpChooseTech == civ6_xp2_abi::MakeHash("RESEARCH"));
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpChooseTech == 0x6E273371u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpChooseCivic == civ6_xp2_abi::MakeHash("PROGRESS_CIVIC"));
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpChooseCivic == 0x9FA5C528u);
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

// Verify promoted Deal, Result, Command, Defense & Diplomacy hashes.
static_assert(civ6_xp2_abi::offsets::kHashDealItemGold == 0x05EB0DF7u);
static_assert(civ6_xp2_abi::offsets::kHashDealItemResources == 0xC03F9783u);
static_assert(civ6_xp2_abi::offsets::kHashDealItemCities == 0xD384EEB7u);
static_assert(civ6_xp2_abi::offsets::kHashDealItemAgreements == 0x8BBF84CCu);
static_assert(civ6_xp2_abi::offsets::kHashDealItemCaptive == 0x9CADB110u);
static_assert(civ6_xp2_abi::offsets::kHashDealItemGreatWork == 0x7B595C2Du);
static_assert(civ6_xp2_abi::offsets::kHashDealItemFavor == 0x89431D84u);
static_assert(civ6_xp2_abi::offsets::kHashDealAgreeOpenBorders == 0xF18DFD9Au);
static_assert(civ6_xp2_abi::offsets::kHashDealAgreeAlliance == 0x6932036Bu);
static_assert(civ6_xp2_abi::offsets::kHashDealAgreePeace == 0x209AFA81u);
static_assert(civ6_xp2_abi::offsets::kHashDealAgreeJointWar == 0x236DDA8Au);
static_assert(civ6_xp2_abi::offsets::kHashDealAgreeThirdWar == 0xB4F62DA2u);
static_assert(civ6_xp2_abi::offsets::kHashParamWarType == 0xC9F3BFE3u);
static_assert(civ6_xp2_abi::offsets::kHashResKeyPlots == 0x7341AB55u);
static_assert(civ6_xp2_abi::offsets::kHashCmdManageCitizen == 0x2B759233u);
static_assert(civ6_xp2_abi::offsets::kHashDefenseGarrison == civ6_xp2_abi::MakeHash("DISTRICT_DEFENSE_GARRISON"));
static_assert(civ6_xp2_abi::offsets::kHashDefenseGarrison == 0x5E97D629u);
static_assert(civ6_xp2_abi::offsets::kHashDefenseOuter == civ6_xp2_abi::MakeHash("DISTRICT_DEFENSE_OUTER"));
static_assert(civ6_xp2_abi::offsets::kHashDefenseOuter == 0x6DA56A3Du);
static_assert(civ6_xp2_abi::offsets::kHashStmtWarnTroops == 0xFD477C47u);
static_assert(civ6_xp2_abi::offsets::kHashStmtWarnSettle == 0xBDC2FDABu);
static_assert(civ6_xp2_abi::offsets::kHashStmtWarnConvert == 0x7E1DC89Cu);
static_assert(civ6_xp2_abi::offsets::kHashStmtWarnSpy == 0x20592D83u);
static_assert(civ6_xp2_abi::offsets::kHashStmtWarnArtifacts == 0x9BA93CC2u);
static_assert(civ6_xp2_abi::offsets::kHashPromiseBorderTroops ==
              civ6_xp2_abi::MakeHash("PLEDGE_KEEP_TROOPS_AWAY_FROM_ME"));
static_assert(civ6_xp2_abi::offsets::kHashPromiseBorderTroops == 0x9C55A0D8u);
static_assert(civ6_xp2_abi::offsets::kHashPromiseKeepTroopsAway ==
              civ6_xp2_abi::MakeHash("PROMISE_KEEP_TROOPS_AWAY_FROM_ME"));
static_assert(civ6_xp2_abi::offsets::kHashPromiseKeepTroopsAway == 0x46209C01u);
static_assert(civ6_xp2_abi::offsets::kHashPromiseDontSettle == 0xFADF5055u);
static_assert(civ6_xp2_abi::offsets::kHashPromiseDontConvert == 0xEF5EA8C1u);
static_assert(civ6_xp2_abi::offsets::kHashPromiseDontSpy == 0xC298A89Cu);
static_assert(civ6_xp2_abi::offsets::kHashPromiseDontDigArtifacts == 0x1347B09Fu);
static_assert(civ6_xp2_abi::offsets::kHashActSetDelegation == 0xC08D3473u);
static_assert(civ6_xp2_abi::offsets::kHashActSetEmbassy == 0xE7BAC8F1u);
static_assert(civ6_xp2_abi::offsets::kHashActDeclareFriend == 0xC0B4A8BFu);
static_assert(civ6_xp2_abi::offsets::kHashActRenewAlliance == 0x0F46727Fu);
static_assert(civ6_xp2_abi::offsets::kHashActSetOpenBorders == 0xB4F9542Du);
static_assert(civ6_xp2_abi::offsets::kHashActMakePromise == 0x7A5C1020u);

// Fixed CityCmdPurchase + new Activity / WarTypes / DiploAction / Spy / PlayerOp hashes.
static_assert(civ6_xp2_abi::offsets::kHashCityCmdPurchase == civ6_xp2_abi::MakeHash("PURCHASE"));
static_assert(civ6_xp2_abi::offsets::kHashCityCmdPurchase == 0x58DBB288u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpDiploDeclareWar == civ6_xp2_abi::MakeHash("DECLARE_WAR"));
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpDiploDeclareWar == 0xB6E469AFu);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpDiploMakePeace == civ6_xp2_abi::MakeHash("MAKE_PEACE"));
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpDiploMakePeace == 0x19A71B70u);
static_assert(civ6_xp2_abi::offsets::kHashParamPlotPurchase == civ6_xp2_abi::MakeHash("PARAM_PLOT_PURCHASE"));
static_assert(civ6_xp2_abi::offsets::kHashParamPlotPurchase == 0xD17440AEu);
static_assert(civ6_xp2_abi::offsets::kHashActivityAwake == civ6_xp2_abi::MakeHash("ACTIVITY_AWAKE"));
static_assert(civ6_xp2_abi::offsets::kHashActivityAwake == 0x6B25012Eu);
static_assert(civ6_xp2_abi::offsets::kHashActivityIntercept == civ6_xp2_abi::MakeHash("ACTIVITY_INTERCEPT"));
static_assert(civ6_xp2_abi::offsets::kHashActivityIntercept == 0x5FF1BBDFu);
static_assert(civ6_xp2_abi::offsets::kHashActivityJump == civ6_xp2_abi::MakeHash("ACTIVITY_JUMP"));
static_assert(civ6_xp2_abi::offsets::kHashActivityJump == 0xBC050F9Au);
static_assert(civ6_xp2_abi::offsets::kHashActivityOperation == civ6_xp2_abi::MakeHash("ACTIVITY_OPERATION"));
static_assert(civ6_xp2_abi::offsets::kHashActivityOperation == 0x490CC8E1u);
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
static_assert(civ6_xp2_abi::offsets::kHashActivityExplore == civ6_xp2_abi::MakeHash("ACTIVITY_EXPLORE"));
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif
static_assert(civ6_xp2_abi::offsets::kHashWarSurprise == civ6_xp2_abi::MakeHash("SURPRISE_WAR"));
static_assert(civ6_xp2_abi::offsets::kHashWarFormal == civ6_xp2_abi::MakeHash("FORMAL_WAR"));
static_assert(civ6_xp2_abi::offsets::kHashWarIdeological == civ6_xp2_abi::MakeHash("IDEOLOGICAL_WAR"));
static_assert(civ6_xp2_abi::offsets::kHashDiploDeclareFriendship ==
              civ6_xp2_abi::MakeHash("DIPLOACTION_DECLARE_FRIENDSHIP"));
static_assert(civ6_xp2_abi::offsets::kHashDiploDelegation ==
              civ6_xp2_abi::MakeHash("DIPLOACTION_DIPLOMATIC_DELEGATION"));
static_assert(civ6_xp2_abi::offsets::kHashDiploEmbassy == civ6_xp2_abi::MakeHash("DIPLOACTION_RESIDENT_EMBASSY"));
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSpyCounterspy ==
              civ6_xp2_abi::MakeHash("UNITOPERATION_SPY_COUNTERSPY"));
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSpySiphonFunds ==
              civ6_xp2_abi::MakeHash("UNITOPERATION_SPY_SIPHON_FUNDS"));
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSpyBreachDam ==
              civ6_xp2_abi::MakeHash("UNITOPERATION_SPY_BREACH_DAM"));
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSpyTravelNewCity ==
              civ6_xp2_abi::MakeHash("UNITOPERATION_SPY_TRAVEL_NEW_CITY"));
// 10 PlayerOperations (Windows 1.0.12.74 binary-confirmed)
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpExecuteScript == 0xC665AD08u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpStartObserverMode == 0xDAA47655u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpNameCorporation == 0x14180186u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpComplimentPride == 0x9FC14F7Au);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpWcIndicateDesire == 0x20260530u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpWcLookedAtAvail == 0x1B75025Au);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpHireClan == 0x93D53977u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpBribeClan == 0x5229C613u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpRansomClan == 0x3BCABF44u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpInciteClan == 0xD2A827ABu);
// 4 UnitOperationTypes (Windows 1.0.12.74 binary-confirmed)
static_assert(civ6_xp2_abi::offsets::kHashUnitOpCauseDisaster == 0xA92585ADu);
static_assert(civ6_xp2_abi::offsets::kHashUnitOpExecuteScript == 0xA590BA46u);
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSoothsayerSacrifice == 0x6E290AF6u);
static_assert(civ6_xp2_abi::offsets::kHashUnitOpSpyZombify == 0x8C676517u);
// 17 UnitCommandTypes (Windows 1.0.12.74 binary-confirmed)
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdAreaDamageHeal == 0x2B5D4664u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdCompleteDistrict == 0xCC3352ACu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdCreateRandomRes == 0xDFDA903Bu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdDestroyDev == 0x55FBB654u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdExecuteScript == 0x4D75CF01u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdForceLevyMilitary == 0xE6A84CBEu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdGrantEnvoy == 0xBD267D77u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdKillWeakerUnit == 0x19D6E65Cu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdNavalGoldRaid == 0x9B988476u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdPetTheDog == 0xBA044881u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdRandomTechBoost == 0xA3ACD12Fu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdReleaseLevy == 0xA366B090u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdResourceInspire == 0x5EA3895Fu);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdRestoreUnitMoves == 0x5FB835B2u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdTransformUnit == 0xA46EFBB1u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdTreatClanDisperse == 0x25EB8706u);
static_assert(civ6_xp2_abi::offsets::kHashUnitCmdTreatClanRaid == 0xAD4CD51Eu);

// Verify newly promoted aliases, offsets, vtable slots, flags & engine enums.
static_assert(civ6_xp2_abi::offsets::kOffCityBuildQueue == civ6_xp2_abi::city::kBuildQueue);
static_assert(civ6_xp2_abi::offsets::kOffCityBuildQueue == civ6_xp2_abi::offsets::kOffCityBuildQueueAuto + 0x10u);
static_assert(civ6_xp2_abi::offsets::kOffPlotVtblGetCityAttrs == civ6_xp2_abi::plot::kVtGetCityAttrs);
static_assert(civ6_xp2_abi::offsets::kPlotVtblGetCityAttrsSlot == 6u);
static_assert(civ6_xp2_abi::offsets::kOffListNodeValue == 0x000u);
static_assert(civ6_xp2_abi::offsets::kOffListNodeNext == civ6_xp2_abi::player::kListNext);
static_assert(civ6_xp2_abi::offsets::kOffTypesVecCount == offsetof(civ6_xp2_abi::TypesVecHeader, size));
static_assert(civ6_xp2_abi::offsets::kResTargetPossStride == civ6_xp2_abi::congress::kTargetPossStride);
static_assert(civ6_xp2_abi::offsets::kOffVisLayerCount == civ6_xp2_abi::visibility_layer::kCount);
static_assert(civ6_xp2_abi::offsets::kOffVisLayerVals == civ6_xp2_abi::visibility_layer::kVals);
static_assert(civ6_xp2_abi::offsets::kOffAiTacticalPlayer == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffAiCityBuildCity == 0x090u);
static_assert(civ6_xp2_abi::offsets::kOffAiCulturePlayer == 0x090u);
static_assert(civ6_xp2_abi::offsets::kOffAiResearchPlayer == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffAiGovPlayer == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffAiGrandStratPlayer == 0x090u);
static_assert(civ6_xp2_abi::offsets::kOffAiReligiousPlayer == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffAiEconomicPlayer == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffAiMilitaryPlayer == 0x090u);
static_assert(civ6_xp2_abi::offsets::kOffReqSubject == 0x040u);
static_assert(civ6_xp2_abi::offsets::kOffPlayerSubjectThunkAdj == 0x008u);
static_assert(civ6_xp2_abi::offsets::kOffFeatMgrIManagerThunk == 0x018u);
static_assert(civ6_xp2_abi::offsets::kSubjectVtblGetInterfaceSlot == 2u);
static_assert(civ6_xp2_abi::offsets::kSubjectHolderVtblGetPlayerSlot == 1u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblDtorSlot == 0u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetTypeSlot == 1u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetSubTypeSlot == 2u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblSetSubTypeSlot == 3u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetAmountSlot == 6u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblSetAmountSlot == 7u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetMaxAmountSlot == 8u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetValTypeSlot == 10u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblSetValTypeSlot == 11u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblIsMutualSlot == 15u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblIsExpiredSlot == 16u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblGetParamsSlot == 31u);
static_assert(civ6_xp2_abi::offsets::kDealItemVtblEditParamsSlot == 32u);
static_assert(civ6_xp2_abi::offsets::kVariantMapVtblFindSlot == 12u);
static_assert(civ6_xp2_abi::offsets::kVariantMapVtblSetUInt32Slot == 37u);
static_assert(civ6_xp2_abi::offsets::kVariantMapVtblSetInt32Slot == 38u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblStride == 0x178u);
static_assert(civ6_xp2_abi::offsets::kResTargetClassCount == 16u);
static_assert(civ6_xp2_abi::offsets::kPlotFlagImpassable == 0x08u);
static_assert(civ6_xp2_abi::offsets::kBldgDefFlag2RequiresPlacement == 0x10u);
static_assert(civ6_xp2_abi::offsets::kUnitDefFlag2MustPurchase == 0x80u);
static_assert(civ6_xp2_abi::offsets::kVotingRestrictNoUpvote == 0x01u);
static_assert(civ6_xp2_abi::offsets::kVotingRestrictNoDownvote == 0x02u);
static_assert(civ6_xp2_abi::offsets::kCongressRestrictionNone == 0xFFFFFFFFu);
static_assert(civ6_xp2_abi::offsets::kBuildQueueNodeFlagRepair == 0x01u);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::None) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::Demanded) == 5);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::Inspect) == 7);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::Closed) == 8);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::Pending) == 9);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::EqualizeFailed) == 10);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::Gifted) == 11);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealProposalAction::RejectedPermanent) == 12);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealValidationResult::Invalid) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealValidationResult::Valid) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealValidationResult::MissingDependency) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealDirection::Outgoing) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealDirection::Incoming) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealCitySubType::None) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealCitySubType::Cede) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DealCitySubType::Offer) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueOrderType::Project) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::UseRequest) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Exclusive) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Prepend) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Append) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Default) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::InsertAt) == 4);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::PopFront) == 5);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::PopBack) == 6);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::RemoveAt) == 7);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Clear) == 8);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::Swap) == 9);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::MoveTo) == 10);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::BuildQueueInsertMode::ReplaceAt) == 11);
static_assert(civ6_xp2_abi::offsets::kOffEmergIsExpired == 0x011u);
static_assert(civ6_xp2_abi::offsets::kOffEmergForceTargetWin == 0x012u);
static_assert(civ6_xp2_abi::offsets::kOffEmergDataType == 0x090u);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::PlayerOpReqMode::Exclusive) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::PlayerOpReqMode::Prepend) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::PlayerOpReqMode::Append) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::AiCtrlPriority::Done) == -1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::AiCtrlPriority::Activate) == 4);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::CityDestroyDirective::Refuse) == 4);
static_assert(sizeof(civ6_xp2_abi::offsets::CityTransferType) == 4u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::ByCombat) ==
              civ6_xp2_abi::MakeHash("BY_COMBAT"));
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::ByCulturalIdentity) ==
              civ6_xp2_abi::MakeHash("BY_CULTURAL_IDENTITY"));
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::ByGift) ==
              civ6_xp2_abi::MakeHash("BY_GIFT"));
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::ByLiberation) ==
              civ6_xp2_abi::MakeHash("BY_LIBERATION"));
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::BySettler) ==
              civ6_xp2_abi::MakeHash("BY_SETTLER"));
static_assert(static_cast<uint32_t>(civ6_xp2_abi::offsets::CityTransferType::None) == 0xFFFFFFFFu);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::None) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::Limited) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::Full) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::Secret) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::TopSecret) == 4);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::DiplomaticVisibilityType::TopSecret) ==
              civ6_xp2_abi::kMaxDiploVisLevel);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::None) == -1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::Killed) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::Captured) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::FailEscape) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::FailUndetected) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::SuccessDetected) == 4);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::EspionageResultType::SuccessUndetected) == 5);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::None) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::GoodyHut) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::BarbarianCamp) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::BattleFought) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::ShipSunk) == 4);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ArtifactType::HeroicRelic) == 5);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ResourceAmountSource::Owned) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ResourceAmountSource::Imported) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::ResourceAmountSource::Exported) == 2);
static_assert(civ6_xp2_abi::offsets::kQuestStateActive == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::YieldType::Gold) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::YieldType::Faith) == 5);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::MilitaryFormationType::ArmyOrArmada) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::RequirementResult::Met) == 0);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::RequirementResult::NotMet) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::RequirementResult::AlwaysMet) == 2);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::RequirementResult::NeverMet) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::offsets::RequirementResult::MetOnce) == 4);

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
static_assert(civ6_xp2_abi::rva::kGameProcessorEndTurn == 0x049900u);
static_assert(civ6_xp2_abi::rva::kFeatureGetIceLossEvent == 0x723A00u);
static_assert(civ6_xp2_abi::rva::kTechsGetNumResearched == 0x332EB0u);
static_assert(civ6_xp2_abi::rva::kPlayerStatsMilitaryStr == 0x32ADB0u);
static_assert(civ6_xp2_abi::rva::kPlayerTradeGetRange == 0x33D710u);
static_assert(civ6_xp2_abi::rva::kUnitGetArchState == civ6_xp2_abi::rva::kFAutoVarEdit);
static_assert(civ6_xp2_abi::rva::kGlobalsEditMap == 0x044D40u);
static_assert(civ6_xp2_abi::rva::kVtblFAutoVarCityPower == 0x9CA228u);
// World Congress 16-vtable Resolution*Target map (0x9F6A00 + idx * 0x178, idx = 0..15).
static_assert(civ6_xp2_abi::rva::kVtblResTargetBase == 0x9F6A00u);
static_assert(civ6_xp2_abi::offsets::kResTargetTypePlayer == 0);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblGetResolutionTypeSlot == 0u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblGetTargetTypeSlot == 1u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblFindResolutionOptionsSlot == 3u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblSetDefaultSlot == 23u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblGetChosenSlot == 43u);
static_assert(civ6_xp2_abi::offsets::kResTargetVtblGetFinalSlot == 44u);
static_assert(civ6_xp2_abi::rva::kVtblResPlayerTarget == 0x9F6A00u);
static_assert(civ6_xp2_abi::rva::kVtblResReligionTarget == 0x9F6B78u);
static_assert(civ6_xp2_abi::rva::kVtblResResourceTarget == 0x9F6CF0u);
static_assert(civ6_xp2_abi::rva::kVtblResUnitPromotionTarget == 0x9F6E68u);
static_assert(civ6_xp2_abi::rva::kVtblResDistrictTarget == 0x9F6FE0u);
static_assert(civ6_xp2_abi::rva::kVtblResPolicyTarget == 0x9F7158u);
static_assert(civ6_xp2_abi::rva::kVtblResGovernmentTarget == 0x9F72D0u);
static_assert(civ6_xp2_abi::rva::kVtblResProjectTarget == 0x9F7448u);
static_assert(civ6_xp2_abi::rva::kVtblResGreatWorkObjectTarget == 0x9F75C0u);
static_assert(civ6_xp2_abi::rva::kVtblResGreatPersonClassTarget == 0x9F7738u);
static_assert(civ6_xp2_abi::rva::kVtblResMinorCivBonusTarget == 0x9F78B0u);
static_assert(civ6_xp2_abi::rva::kVtblResGovernorTarget == 0x9F7A28u);
static_assert(civ6_xp2_abi::rva::kVtblResYieldTarget == 0x9F7BA0u);
static_assert(civ6_xp2_abi::rva::kVtblResBuildingTarget == 0x9F7D18u);
static_assert(civ6_xp2_abi::rva::kVtblResFeatureTarget == 0x9F7E90u);
static_assert(civ6_xp2_abi::rva::kVtblResUnitOperationTarget == 0x9F8008u);
static_assert((civ6_xp2_abi::rva::kVtblResPlayerTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Player) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResPlayerTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::kResTargetTypePlayer) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResReligionTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Religion) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResResourceTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Resource) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResUnitPromotionTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::UnitPromotion) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert(civ6_xp2_abi::offsets::ResolutionTargetType::UnitPromotionClass ==
              civ6_xp2_abi::offsets::ResolutionTargetType::UnitPromotion);
static_assert((civ6_xp2_abi::rva::kVtblResDistrictTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::District) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResPolicyTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Policy) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResGovernmentTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Government) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResProjectTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Project) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResGreatWorkObjectTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::GreatWorkObject) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResGreatPersonClassTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::GreatPersonClass) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResMinorCivBonusTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::MinorCivBonus) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResGovernorTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Governor) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResYieldTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Yield) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResBuildingTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Building) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResFeatureTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::Feature) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);
static_assert((civ6_xp2_abi::rva::kVtblResUnitOperationTarget - civ6_xp2_abi::rva::kVtblResTargetBase) ==
              static_cast<std::uintptr_t>(civ6_xp2_abi::offsets::ResolutionTargetType::UnitOperation) *
                  civ6_xp2_abi::offsets::kResTargetVtblStride);

// Fixed -0x7C0 kDefs* RVAs and newly added companion/scenario RVAs.
static_assert(civ6_xp2_abi::rva::kDefsGovernmentSlots == 0x7D0C40u);
static_assert(civ6_xp2_abi::rva::kDefsGovernorPromotions == 0x7D0D00u);
static_assert(civ6_xp2_abi::rva::kDefsQuests == 0x7D14E0u);
static_assert(civ6_xp2_abi::rva::kDefsReligions == 0x7D16A0u);
static_assert(civ6_xp2_abi::rva::kDefsYields == 0x7D1D20u);
static_assert(civ6_xp2_abi::rva::kCongressSubmitResGov == 0x405EF0u);
static_assert(civ6_xp2_abi::rva::kCongressSubmitResPolicy == 0x4063A0u);
static_assert(civ6_xp2_abi::rva::kCongressGovSetDefault == 0x3D02E0u);
static_assert(civ6_xp2_abi::rva::kPlayerUnitsCreate == 0x34CC10u);
static_assert(civ6_xp2_abi::rva::kAiDiploGetModifiers == 0x4304E0u);
static_assert(civ6_xp2_abi::rva::kTradeMgrStartRoute == 0x390CB0u);
static_assert(civ6_xp2_abi::rva::kTradeRouteInitialize == 0x393DD0u);
static_assert(civ6_xp2_abi::rva::kRulesEspGetCounterSpy == 0x3731E0u);
static_assert(civ6_xp2_abi::rva::kBarbarianOnCitySpotted == 0x0DC460u);
static_assert(civ6_xp2_abi::rva::kDefLookupByHash1C == 0x1AF580u);
static_assert(civ6_xp2_abi::rva::kDefLookupByHash24 == 0x0678D0u);

// Newly promoted GlobalParameters, Player::Manager, Map::InstanceValues, Trade::Route, CulturalIdentity offsets.
static_assert(civ6_xp2_abi::offsets::kOffGlobalParamRequestFavor == 0x34Cu);
static_assert(civ6_xp2_abi::offsets::kOffGlobalParamNextEraCountdown == 0x524u);
static_assert(civ6_xp2_abi::offsets::kOffGlobalParamCityMaxBuyPlot == 0x124u);
static_assert(civ6_xp2_abi::offsets::kOffGlobalParamParadropLongRng == 0x548u);
static_assert(civ6_xp2_abi::offsets::kOffGlobalParamPantheonMinFaith == 0x5CCu);
static_assert(civ6_xp2_abi::offsets::kOffPlayerMgrAliveMajorBegin == civ6_xp2_abi::congress::kPmAliveBegin);
static_assert(civ6_xp2_abi::offsets::kOffPlayerMgrAliveMajorEnd == civ6_xp2_abi::congress::kPmAliveEnd);
static_assert(civ6_xp2_abi::offsets::kOffPlayerMgrLocalPlayer == 0x2DA8u);
static_assert(civ6_xp2_abi::offsets::kOffPlayerMgrLocalObserver == 0x2DACu);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesVisMgr == 0x000u);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesAreas == 0x060u);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesLandmasses == 0x0C8u);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesContinents == 0x368u);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesCities == 0x3B0u);
static_assert(civ6_xp2_abi::offsets::kOffCityCultPotentialXferAuto == 0x170u);
static_assert(civ6_xp2_abi::offsets::kOffCityCultPotentialXferPlayer == 0x180u);
static_assert(civ6_xp2_abi::rva::kGuidPlayerSubject == 0xA9A628u);
static_assert(civ6_xp2_abi::rva::kGlobalParamsPtr == 0xB8AA70u);
static_assert(civ6_xp2_abi::rva::kTradeMgrGetEarliestEnd == 0x38EFE0u);
static_assert(civ6_xp2_abi::offsets::kTradeRouteStride == 0x070u);
static_assert(civ6_xp2_abi::offsets::kOffTradeRouteId == 0x000u);
static_assert(civ6_xp2_abi::offsets::kOffTradeRouteStartTurn == 0x004u);
static_assert(civ6_xp2_abi::offsets::kOffTradeRouteTraderUnitId == 0x00Cu);
static_assert(civ6_xp2_abi::offsets::kOffGameErasCurrentEra == 0x0B8u);
static_assert(civ6_xp2_abi::offsets::kOffGameErasCurrentEraStart == 0x0D0u);
static_assert(civ6_xp2_abi::offsets::kOffGameErasNextCountdown == 0x0E8u);

// Verify newly promoted Plot, Map, City, District, Unit, Player, Game offsets & RVAs.
static_assert(civ6_xp2_abi::offsets::kOffPlotAreaPtr == 0x008u);
static_assert(civ6_xp2_abi::offsets::kOffPlotRiverEFlow == 0x034u);
static_assert(civ6_xp2_abi::offsets::kOffPlotRiverSEFlow == 0x035u);
static_assert(civ6_xp2_abi::offsets::kOffPlotRiverSWFlow == 0x036u);
static_assert(civ6_xp2_abi::offsets::kOffPlotRiverCrossingMask == 0x038u);
static_assert(civ6_xp2_abi::offsets::kOffPlotCliffCrossingMask == 0x039u);
static_assert(civ6_xp2_abi::offsets::kPlotFlagHills == 0x01u);
static_assert(civ6_xp2_abi::offsets::kPlotFlagNEOfRiver == 0x10u);
static_assert(civ6_xp2_abi::offsets::kPlotFlagWOfRiver == 0x20u);
static_assert(civ6_xp2_abi::offsets::kPlotFlagNWOfRiver == 0x40u);
static_assert(civ6_xp2_abi::offsets::kOffPlotResourceCount == 0x042u);
static_assert(civ6_xp2_abi::offsets::kOffPlotImprovementOwner == 0x046u);
static_assert(civ6_xp2_abi::offsets::kOffPlotCachedAppeal == 0x04Au);
static_assert(civ6_xp2_abi::offsets::kOffPlotUnitCount == 0x04Cu);
static_assert(civ6_xp2_abi::offsets::kOffCityAttrWorkingCityId == civ6_xp2_abi::city_attr::kWorkingCityId);
static_assert(civ6_xp2_abi::offsets::kOffCityAttrValidDomains == civ6_xp2_abi::city_attr::kValidDomains);
static_assert(civ6_xp2_abi::offsets::kOffCityAttrWonderType == civ6_xp2_abi::city_attr::kWonderType);
static_assert(civ6_xp2_abi::offsets::kOffMapLandPlotCount == 0x100u);
static_assert(civ6_xp2_abi::offsets::kOffMapValuesPtr == 0x280u);
static_assert(civ6_xp2_abi::offsets::kOffCityIsOccupied == 0x328u);
static_assert(civ6_xp2_abi::offsets::kOffCityNamePtr == 0x8A0u);
static_assert(civ6_xp2_abi::offsets::kOffDistrictCityId == 0x0D8u);
static_assert(civ6_xp2_abi::offsets::kOffDistrictIsPillaged == 0x458u);
static_assert(civ6_xp2_abi::offsets::kOffUnitDefPtr == 0x098u);
static_assert(civ6_xp2_abi::offsets::kOffUnitIsEmbarked == 0x2B8u);
static_assert(civ6_xp2_abi::offsets::kOffUnitHeroClassType == 0xD08u);
static_assert(civ6_xp2_abi::offsets::kOffPlayerEras == 0x738u);
static_assert(civ6_xp2_abi::offsets::kOffPlayerWMDs == 0x758u);
static_assert(civ6_xp2_abi::offsets::kOffGameMap == 0x248u);
static_assert(civ6_xp2_abi::offsets::kOffGameInitialized == 0x2A4u);
static_assert(civ6_xp2_abi::rva::kAlignedFree == civ6_xp2_abi::rva::kFiraxisFree);
static_assert(civ6_xp2_abi::rva::kPlotIsHills == 0x060220u);
static_assert(civ6_xp2_abi::rva::kPlotGetYield == 0x05F6D0u);
static_assert(civ6_xp2_abi::rva::kUnitCanMove == 0x3A1EB0u);
static_assert(civ6_xp2_abi::rva::kDllCreateGameContext == 0x752D90u);
static_assert(civ6_xp2_abi::rva::kDllDestroyGameContext == 0x752DA0u);
static_assert(civ6_xp2_abi::rva::kVtblExportsGame == 0xA10F48u);
static_assert(civ6_xp2_abi::rva::kVtblMemoryIStream == 0xABFFA0u);
static_assert(civ6_xp2_abi::rva::kVtblMemoryOStream == 0xAC0000u);
static_assert(civ6_xp2_abi::rva::kAutoplaySetActive == 0x042690u);
static_assert(civ6_xp2_abi::rva::kTypedVariantMapRead == 0x99E7B0u);
static_assert(civ6_xp2_abi::rva::kMemoryBufferGrowToFit == 0x991BA0u);
static_assert(civ6_xp2_abi::rva::kMemoryBufferGrowToFitAlign == 0x991AE0u);

// Verify opt-in Host & Serialization ABI (GameCoreXP2HostAbi.h).
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::Guid>);
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::MemoryBuffer>);
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::FastDelegate1MemBuf>);
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::StreamReadRequest>);
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::MemoryStreamHeader>);
static_assert(std::is_trivially_copyable_v<civ6_xp2_abi::host::TempHeap>);
static_assert(civ6_xp2_abi::host::context_vtbl::kSlotCount == 80u);
static_assert(civ6_xp2_abi::host::context_vtbl::kLoad == 46u);
static_assert(civ6_xp2_abi::host::context_vtbl::kQueueMessage == 70u);
static_assert(civ6_xp2_abi::host::game_vtbl::kSlotCount == 41u);
static_assert(civ6_xp2_abi::host::game_vtbl::kUpdate == 6u);
static_assert(civ6_xp2_abi::host::game_vtbl::kGetCurrentTurn == 29u);
static_assert(civ6_xp2_abi::host::istream_vtbl::kSlotCount == 12u);
static_assert(civ6_xp2_abi::host::ostream_vtbl::kSlotCount == 7u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSlotCount == 46u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kHasGameCoreLock == 6u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kTryGameCoreLock == 9u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kIsMainThread == 12u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSendMessageById == 15u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSendMessageToLocalById == 17u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kRegisterEvent == 18u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kRegisterEventParameter == 19u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSendEventStream == 21u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetNetworkLocalPlayerId == 26u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetPathList == 27u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetPlayerColorTypeHash == 31u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetGameSyncManager == 33u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kIsTurnUnreadyRequested == 36u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kIsRequestingPlayerReactivation == 36u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSetConfiguration == 37u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kSendConfigurationEvent == 38u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetGameplayDbPath == 39u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetConfigurationDbPath == 40u);
static_assert(civ6_xp2_abi::host::engine_utility_vtbl::kGetLocalOptions == 44u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::EndTurn) == 0x2CC9A6B5u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::UnreadyTurn) == 0xBDAB643Du);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::Retire) == 0xF14E497Eu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::GameUpdate) == 0xB186B9FBu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::GamePaused) == 0x6F12C218u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerConnect) == 0x23CABDA3u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerDisconnect) == 0x41E7A9A4u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerSwap) == 0xDD63E281u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerModStatus) == 0x81D781CAu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerSnapshotRequested) == 0x79ABA4FEu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayerSnapshotProcessed) == 0xC602A4DAu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::HostMigrationStarted) == 0x54A274F6u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::HostMigrationFinished) == 0x7D1B3C78u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayByCloudYourTurn) == 0x1EC6A3BFu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::ActionTypes::PlayByCloudNewComplete) == 0xC382D863u);
static_assert(static_cast<int32_t>(civ6_xp2_abi::host::SlotStatus::Computer) == 1);
static_assert(static_cast<int32_t>(civ6_xp2_abi::host::SlotStatus::Taken) == 3);
static_assert(static_cast<int32_t>(civ6_xp2_abi::host::DirectionTypes::Count) == 6);
static_assert(static_cast<int32_t>(civ6_xp2_abi::host::FlowDirectionTypes::Count) == 6);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::TurnPhaseTypes::Simultaneous) == 0x9AABB6BFu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::TurnPhaseTypes::SinglePlayer) == 0x2A45183Du);
static_assert(sizeof(civ6_xp2_abi::host::VariantValueType) == 2u);
static_assert(static_cast<uint16_t>(civ6_xp2_abi::host::VariantValueType::None) == 0u);
static_assert(static_cast<uint16_t>(civ6_xp2_abi::host::VariantValueType::TypedVariantMap) == 10u);
static_assert(static_cast<uint16_t>(civ6_xp2_abi::host::VariantValueType::ZLibDDSImage) == 24u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::Units) == 0x0169297Fu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::Production) == 0xE162694Fu);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::Research) == 0xEEF11BF9u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::WorldCongressSession) == 0xB8251565u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::Artifact) == 0xF1FF2B17u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::WorldCongressLook) == 0x672ED501u);
static_assert(static_cast<uint32_t>(civ6_xp2_abi::host::EndTurnBlockingTypes::WorldCongressResults) == 0xF7C224A5u);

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
    failures += Check(std::strcmp(civ6_xp2_abi::kGameBuildVersion, "1.0.12.74") == 0,
                      "kGameBuildVersion == 1.0.12.74");
    civ6_xp2_abi::ComponentID cid{};
    failures += Check(cid.playerId == -1 && cid.componentType == 0u && cid.id == -1,
                      "ComponentID default values");
    civ6_xp2_abi::PlotCoord coord{};
    failures += Check(coord.x == -1 && coord.y == -1, "PlotCoord default values");
    civ6_xp2_abi::PlayerCityId pcid{};
    failures += Check(pcid.playerId == -1 && pcid.pad == 0 && pcid.cityId == -1, "PlayerCityId default values");
    civ6_xp2_abi::TypedVariant tv{};
    failures += Check(tv.type == 2u && tv.modifiers == 0u && tv.pad == 0u && tv.val == 0 && tv.flags == 0u,
                      "TypedVariant default values");
    civ6_xp2_abi::TrackedValue trk{};
    failures += Check(trk.hasMin == 0u && trk.hasMax == 0u && trk.valFp == 0, "TrackedValue default values");
    civ6_xp2_abi::MsvcRefCountBaseHeader rc{};
    failures += Check(rc.vtable == nullptr && rc.uses == 0 && rc.weaks == 0, "MsvcRefCountBaseHeader default values");
    civ6_xp2_abi::VisibilityLayerRaw vis{};
    failures += Check(vis.count == 0u && vis.vals == nullptr, "VisibilityLayerRaw default values");
    civ6_xp2_abi::UnitInitializationParameters uip{};
    failures += Check(uip.templateType == -1 && uip.unitType == -1 && uip.unitId == -1 &&
                          uip.formationId == -1 && uip.cityId.playerId == -1 &&
                          uip.cityId.componentType == civ6_xp2_abi::kComponentTypeCity &&
                          uip.cityId.id == -1 && uip.doNotName == 0u && uip.startsLevied == 0u,
                      "UnitInitializationParameters default values");
    const uint8_t zeroUip[sizeof(uip)] = {};
    failures += Check(std::memcmp(&uip, zeroUip, sizeof(uip)) != 0,
                      "UnitInitializationParameters default sentinels are non-zero");
    civ6_xp2_abi::TradeRouteRaw tr{};
    failures += Check(tr.id == -1 && tr.startTurn == -1 && tr.resourceType == -1 &&
                          tr.resourceQuantity == 0 && tr.finalizing == 0u,
                      "TradeRouteRaw default values");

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
                    kCppStandard);
    }
    return failures == 0 ? 0 : 1;
}
