#pragma once

// Clean-room C++20 ABI definitions for Civilization VI: Gathering Storm (XP2)
// single-player modding interoperability (x86-64; tested on build 1.0.12.74).
//
// Design constraints:
//   - Pure C++20 constexpr header: zero Windows headers, zero STL, zero runtime logic,
//     zero static destructors, zero machine-code bytes.

#include <cstddef>
#include <cstdint>

// Portable calling convention annotation for GameCore_XP2 MSVC x64 entry points.
#ifndef CIV6_XP2_ABI_CALL
#ifdef _WIN32
#define CIV6_XP2_ABI_CALL __cdecl
#else
#define CIV6_XP2_ABI_CALL
#endif
#endif

namespace civ6_xp2_abi {

static_assert(sizeof(void*) == 8, "civ6_xp2_abi targets the 64-bit x86-64 GameCore_XP2 ABI");

// Currently tested/verified GameCore_XP2 build version (multi-version target).
inline constexpr const char* kGameBuildVersion = "1.0.12.74";

// ---------------------------------------------------------------------------
// Engine-wide ABI limits & numeric scaling constants
// ---------------------------------------------------------------------------

inline constexpr std::size_t kMaxPlayers         = 64;      // fixed player slot capacity (0..63)
inline constexpr int32_t     kMaxNormalPlayers   = 62;      // Major + Minor civ slots (0..61)
inline constexpr int32_t     kFreeCityPlayerId   = 62;      // Free Cities player slot
inline constexpr int32_t     kBarbarianPlayerId  = 63;      // Barbarians player slot
inline constexpr int32_t     kFixedPointShift    = 8;       // FixedPointT<8> fractional bits
inline constexpr float       kFixedPointScale    = 256.0f;  // FixedPointT<8> divisor (1 << 8)
inline constexpr int32_t     kBuildQueueCapacity = 8;       // Utilities::Queue<BuildQueueNode, 8> capacity
inline constexpr int32_t     kMaxDiploVisLevel   = 4;       // Diplomatic visibility levels [0..4]

// ---------------------------------------------------------------------------
// Verified numeric struct field offsets & layout constants (x64, tested on 1.0.12.74)
// ---------------------------------------------------------------------------

namespace game {
inline constexpr std::size_t kCurrentTurn = 0x0C0;  // int32_t current game turn
}  // namespace game

namespace map {
inline constexpr std::size_t kWidth     = 0x028;  // int32_t map width in plots
inline constexpr std::size_t kHeight    = 0x02C;  // int32_t map height in plots
inline constexpr std::size_t kPlotCount = 0x030;  // int32_t total plot count
inline constexpr std::size_t kPlotsData = 0x1A8;  // Plot* contiguous plot array base
}  // namespace map

namespace plot {
inline constexpr std::size_t kStride         = 0x050;  // sizeof(Plot::Instance)
inline constexpr std::size_t kX              = 0x028;  // int16_t plot X coordinate
inline constexpr std::size_t kY              = 0x02A;  // int16_t plot Y coordinate
inline constexpr std::size_t kAttrHandle     = 0x04E;  // uint16_t CityAttributes sparse pool handle
inline constexpr std::size_t kVtGetCityAttrs = 0x30;   // vtable byte offset for GetCityAttributes
}  // namespace plot

namespace city_attr {
inline constexpr std::size_t kWorkingCityId = 0x008;  // int32_t working city ID (-1 if unworked)
inline constexpr std::size_t kCityId        = 0x00C;  // int32_t owning city ID
inline constexpr std::size_t kDistrictId    = 0x010;  // int32_t district ID on plot
inline constexpr std::size_t kValidDomains  = 0x014;  // int16_t valid domain bitmask
inline constexpr std::size_t kOwner         = 0x01C;  // int8_t owning player ID
inline constexpr std::size_t kWonderType    = 0x01E;  // int16_t wonder building type index (-1 if none)
inline constexpr std::size_t kPoolStride    = 0x028;  // sizeof(CityAttributes pool slot)
inline constexpr std::size_t kPoolDataOff   = 0x008;  // payload offset inside pool slot
}  // namespace city_attr

namespace player {
inline constexpr std::size_t kId            = 0x0D8;  // int32_t player ID
inline constexpr std::size_t kUnits         = 0x6C8;  // Player::Units*
inline constexpr std::size_t kCities        = 0x6D0;  // Player::Cities*
inline constexpr std::size_t kDistricts     = 0x6E8;  // Player::Districts*
inline constexpr std::size_t kCulture       = 0x6F0;  // Player::Culture*
inline constexpr std::size_t kStats         = 0x710;  // Player::Stats*
inline constexpr std::size_t kTechs         = 0x718;  // Player::Techs*
inline constexpr std::size_t kListHead      = 0x0D0;  // intrusive collection head node*
inline constexpr std::size_t kListNext      = 0x010;  // intrusive list node next*
inline constexpr std::size_t kHasTechArr    = 0x138;  // uint8_t* m_abHasTech data (Player::Techs)
inline constexpr std::size_t kHasTechCount  = 0x148;  // uint32_t m_abHasTech count (Player::Techs)
inline constexpr std::size_t kHasCivicArr   = 0x358;  // uint8_t* m_abHasCivic data (Player::Culture)
inline constexpr std::size_t kHasCivicCount = 0x368;  // uint32_t m_abHasCivic count (Player::Culture)
}  // namespace player

namespace city {
inline constexpr std::size_t kId         = 0x0A8;   // int32_t city ID
inline constexpr std::size_t kX          = 0x0C0;   // int32_t city X coordinate
inline constexpr std::size_t kY          = 0x0C4;   // int32_t city Y coordinate
inline constexpr std::size_t kOwner      = 0x0D8;   // int32_t owning player ID
inline constexpr std::size_t kDistricts  = 0xB58;   // embedded City::Districts
inline constexpr std::size_t kBuildings  = 0xCB0;   // embedded City::Buildings
inline constexpr std::size_t kBuildQueue = 0x10D0;  // embedded City::BuildQueue
inline constexpr std::size_t kPower      = 0x1848;  // embedded City::Power
}  // namespace city

namespace district {
inline constexpr std::size_t kType     = 0x0F0;  // int32_t district type index
inline constexpr std::size_t kComplete = 0x3F8;  // uint8_t construction complete flag
}  // namespace district

namespace unit {
inline constexpr std::size_t kId        = 0x0B0;  // int32_t unit ID
inline constexpr std::size_t kType      = 0x0C8;  // int32_t unit type index
inline constexpr std::size_t kFormation = 0x4A8;  // int32_t military formation enum
}  // namespace unit

namespace congress {
inline constexpr std::size_t kMaxPlayers       = civ6_xp2_abi::kMaxPlayers;  // fixed player slot capacity
inline constexpr std::size_t kResChoices       = 0x004;  // int32_t[64] resolution option choices
inline constexpr std::size_t kResVotes         = 0x104;  // int32_t[64] resolution vote counts
inline constexpr std::size_t kResWinPlayer     = 0x204;  // int32_t winning player ID
inline constexpr std::size_t kResTargetPtr     = 0x208;  // ResolutionTarget* pointer
inline constexpr std::size_t kTargetChosenArr  = 0x00C;  // int32_t[64] chosen target per player
inline constexpr std::size_t kTargetPossBase   = 0x110;  // TypesVecHeader[64] possible targets
inline constexpr std::size_t kTargetPossStride = 24;     // sizeof(TypesVecHeader)
inline constexpr std::size_t kVtblGetChosenSlot = 43;    // vtable index (+0x158) GetChosenTargetIndices
inline constexpr std::size_t kPmAliveBegin     = 0xFA0;  // Player::Manager alive major IDs begin
inline constexpr std::size_t kPmAliveEnd       = 0xFA8;  // Player::Manager alive major IDs end
}  // namespace congress

namespace lowland {
inline constexpr std::size_t kVecBegin  = 0x038;  // CoastalLowland* begin
inline constexpr std::size_t kVecEnd    = 0x040;  // CoastalLowland* end
inline constexpr std::size_t kStride    = 0x020;  // sizeof(CoastalLowland)
inline constexpr std::size_t kType      = 0x000;  // int32_t lowland type index
inline constexpr std::size_t kPlotIdx   = 0x004;  // int32_t map plot index
inline constexpr std::size_t kFlooded   = 0x01A;  // uint8_t flooded flag
inline constexpr std::size_t kSubmerged = 0x01B;  // uint8_t submerged flag
inline constexpr std::size_t kProtected = 0x01C;  // uint8_t flood-barrier protected flag
}  // namespace lowland

namespace visibility_layer {
inline constexpr std::size_t kCount = 0x008;  // uint32_t plot count in visibility layer
inline constexpr std::size_t kVals  = 0x010;  // const int16_t* per-plot visibility counter array
}  // namespace visibility_layer

// ---------------------------------------------------------------------------
// Shared POD ABI structs
// ---------------------------------------------------------------------------

inline constexpr uint16_t kComponentTypeInvalid  = 0;
inline constexpr uint16_t kComponentTypeUnit     = 1;
inline constexpr uint16_t kComponentTypeCity     = 2;
inline constexpr uint16_t kComponentTypeDistrict = 3;

struct alignas(8) ComponentID {
    int16_t  playerId      = -1;  // +0x00 (-1 = invalid)
    uint16_t componentType = 0;   // +0x02 (kComponentType*)
    int32_t  id            = -1;  // +0x04 (-1 = invalid)
};
static_assert(sizeof(ComponentID) == 8, "ComponentID must be 8 bytes");
static_assert(alignof(ComponentID) == 8, "ComponentID must be 8-byte aligned");
static_assert(offsetof(ComponentID, playerId) == 0x00, "ComponentID::playerId offset mismatch");
static_assert(offsetof(ComponentID, componentType) == 0x02, "ComponentID::componentType offset mismatch");
static_assert(offsetof(ComponentID, id) == 0x04, "ComponentID::id offset mismatch");

struct PlotCoord {
    int32_t x = -1;  // +0x00
    int32_t y = -1;  // +0x04
};
static_assert(sizeof(PlotCoord) == 8, "PlotCoord must be 8 bytes");
static_assert(offsetof(PlotCoord, x) == 0x00, "PlotCoord::x offset mismatch");
static_assert(offsetof(PlotCoord, y) == 0x04, "PlotCoord::y offset mismatch");

struct TypesVecHeader {
    void*    data;  // +0x00
    uint32_t cap;   // +0x08
    uint32_t pad0;  // +0x0C
    uint32_t size;  // +0x10
    uint32_t pad1;  // +0x14
};
static_assert(sizeof(TypesVecHeader) == 24, "TypesVecHeader must be 24 bytes");
static_assert(offsetof(TypesVecHeader, data) == 0x00, "TypesVecHeader::data offset mismatch");
static_assert(offsetof(TypesVecHeader, cap) == 0x08, "TypesVecHeader::cap offset mismatch");
static_assert(offsetof(TypesVecHeader, size) == 0x10, "TypesVecHeader::size offset mismatch");
static_assert(sizeof(TypesVecHeader) == congress::kTargetPossStride,
              "TypesVecHeader size must match congress::kTargetPossStride");

struct EastlVecHeader {
    void*   begin;     // +0x00
    void*   end;       // +0x08
    void*   cap;       // +0x10
    uint8_t alloc[8];  // +0x18
};
static_assert(sizeof(EastlVecHeader) == 32, "EastlVecHeader must be 32 bytes");
static_assert(offsetof(EastlVecHeader, begin) == 0x00, "EastlVecHeader::begin offset mismatch");
static_assert(offsetof(EastlVecHeader, end) == 0x08, "EastlVecHeader::end offset mismatch");
static_assert(offsetof(EastlVecHeader, cap) == 0x10, "EastlVecHeader::cap offset mismatch");
static_assert(offsetof(EastlVecHeader, alloc) == 0x18, "EastlVecHeader::alloc offset mismatch");

struct DefCollectionRaw {
    void* const* idxBegin;   // +0x00
    void* const* idxEnd;     // +0x08
    void* const* idxCap;     // +0x10
    void* const* hashBegin;  // +0x18
    void* const* hashEnd;    // +0x20
};
static_assert(sizeof(DefCollectionRaw) == 40, "DefCollectionRaw must be 40 bytes");
static_assert(offsetof(DefCollectionRaw, idxBegin) == 0x00, "DefCollectionRaw::idxBegin offset mismatch");
static_assert(offsetof(DefCollectionRaw, idxEnd) == 0x08, "DefCollectionRaw::idxEnd offset mismatch");
static_assert(offsetof(DefCollectionRaw, idxCap) == 0x10, "DefCollectionRaw::idxCap offset mismatch");
static_assert(offsetof(DefCollectionRaw, hashBegin) == 0x18, "DefCollectionRaw::hashBegin offset mismatch");
static_assert(offsetof(DefCollectionRaw, hashEnd) == 0x20, "DefCollectionRaw::hashEnd offset mismatch");

struct PlayerCityId {
    int16_t playerId = -1;  // +0x00
    int16_t pad      = 0;   // +0x02
    int32_t cityId   = -1;  // +0x04
};
static_assert(sizeof(PlayerCityId) == 8, "PlayerCityId must be 8 bytes");
static_assert(offsetof(PlayerCityId, playerId) == 0x00, "PlayerCityId::playerId offset mismatch");
static_assert(offsetof(PlayerCityId, pad) == 0x02, "PlayerCityId::pad offset mismatch");
static_assert(offsetof(PlayerCityId, cityId) == 0x04, "PlayerCityId::cityId offset mismatch");

inline constexpr uint16_t kTypedVariantTypeInt32      = 2u;
inline constexpr uint16_t kTypedVariantTypeUInt32     = 3u;
inline constexpr uint32_t kTypedVariantArrayBit       = 29u;
inline constexpr uint32_t kTypedVariantFlagsArrayMask = (1u << kTypedVariantArrayBit);

struct TypedVariant {
    uint16_t type      = kTypedVariantTypeInt32;  // +0x00 Data::VariantValueType (2 = int32, 3 = uint32)
    uint16_t modifiers = 0u;                      // +0x02 Data::VariantModifierType
    uint32_t pad       = 0u;                      // +0x04
    int64_t  val       = 0;                       // +0x08 (low 32 bits for int32/uint32; ptr when array/container)
    uint64_t flags     = 0u;                      // +0x10 (low u32 = elementSize; high u32 at +0x14 = count | flags, bit 29 = ValueIsArray)
};
static_assert(sizeof(TypedVariant) == 24, "TypedVariant must be 24 bytes");
static_assert(offsetof(TypedVariant, type) == 0x00, "TypedVariant::type offset mismatch");
static_assert(offsetof(TypedVariant, modifiers) == 0x02, "TypedVariant::modifiers offset mismatch");
static_assert(offsetof(TypedVariant, pad) == 0x04, "TypedVariant::pad offset mismatch");
static_assert(offsetof(TypedVariant, val) == 0x08, "TypedVariant::val offset mismatch");
static_assert(offsetof(TypedVariant, flags) == 0x10, "TypedVariant::flags offset mismatch");

struct TrackedValue {
    uint8_t hasMin  = 0u;  // +0x00
    uint8_t pad0[3] = {};  // +0x01
    int32_t minFp   = 0;   // +0x04 (FixedPointT<8>)
    uint8_t hasMax  = 0u;  // +0x08
    uint8_t pad1[3] = {};  // +0x09
    int32_t maxFp   = 0;   // +0x0C (FixedPointT<8>)
    int32_t valFp   = 0;   // +0x10 (FixedPointT<8>)
};
static_assert(sizeof(TrackedValue) == 20, "TrackedValue must be 20 bytes");
static_assert(offsetof(TrackedValue, hasMin) == 0x00, "TrackedValue::hasMin offset mismatch");
static_assert(offsetof(TrackedValue, minFp) == 0x04, "TrackedValue::minFp offset mismatch");
static_assert(offsetof(TrackedValue, hasMax) == 0x08, "TrackedValue::hasMax offset mismatch");
static_assert(offsetof(TrackedValue, maxFp) == 0x0C, "TrackedValue::maxFp offset mismatch");
static_assert(offsetof(TrackedValue, valFp) == 0x10, "TrackedValue::valFp offset mismatch");

inline constexpr std::size_t kRefCountVtblDestroySlot    = 0;  // std::_Ref_count_base::_Destroy
inline constexpr std::size_t kRefCountVtblDeleteThisSlot = 1;  // std::_Ref_count_base::_Delete_this

struct MsvcRefCountBaseHeader {
    void* const* vtable = nullptr;  // +0x00
    int32_t      uses   = 0;        // +0x08 (_Uses)
    int32_t      weaks  = 0;        // +0x0C (_Weaks)
};
static_assert(sizeof(MsvcRefCountBaseHeader) == 16, "MsvcRefCountBaseHeader must be 16 bytes");
static_assert(offsetof(MsvcRefCountBaseHeader, vtable) == 0x00, "MsvcRefCountBaseHeader::vtable offset mismatch");
static_assert(offsetof(MsvcRefCountBaseHeader, uses) == 0x08, "MsvcRefCountBaseHeader::uses offset mismatch");
static_assert(offsetof(MsvcRefCountBaseHeader, weaks) == 0x0C, "MsvcRefCountBaseHeader::weaks offset mismatch");

struct VisibilityLayerRaw {
    uint8_t        pad0[8] = {};       // +0x00
    uint32_t       count   = 0u;       // +0x08 (visibility_layer::kCount)
    uint32_t       pad1    = 0u;       // +0x0C
    const int16_t* vals    = nullptr;  // +0x10 (visibility_layer::kVals)
};
static_assert(sizeof(VisibilityLayerRaw) == 24, "VisibilityLayerRaw must be 24 bytes");
static_assert(offsetof(VisibilityLayerRaw, count) == visibility_layer::kCount,
              "VisibilityLayerRaw::count offset mismatch");
static_assert(offsetof(VisibilityLayerRaw, vals) == visibility_layer::kVals,
              "VisibilityLayerRaw::vals offset mismatch");

// GameCore::Unit::InitializationParameters (32 B POD struct, align 8, for Player::Units::Create)
struct UnitInitializationParameters {
    int32_t     templateType = -1;                           // +0x00 m_eTemplate (-1 = default)
    int32_t     unitType     = -1;                           // +0x04 m_eUnitTypeHash (UnitTypes index or MakeHash("UNIT_*"))
    int32_t     unitId       = -1;                           // +0x08 m_uiID (-1 = allocate fresh ID)
    int32_t     formationId  = -1;                           // +0x0C m_uiFormationID (-1 = none)
    ComponentID cityId       = {-1, kComponentTypeCity, -1}; // +0x10 m_CityID (componentType = kComponentTypeCity)
    uint8_t     doNotName    = 0u;                           // +0x18 m_bDoNotName
    uint8_t     startsLevied = 0u;                           // +0x19 m_StartsLevied
    uint8_t     pad[6]       = {};                           // +0x1A..+0x1F tail padding
};
static_assert(sizeof(UnitInitializationParameters) == 32, "UnitInitializationParameters must be 32 bytes");
static_assert(alignof(UnitInitializationParameters) == 8, "UnitInitializationParameters must be 8-byte aligned");
static_assert(offsetof(UnitInitializationParameters, templateType) == 0x00,
              "UnitInitializationParameters::templateType offset mismatch");
static_assert(offsetof(UnitInitializationParameters, unitType) == 0x04,
              "UnitInitializationParameters::unitType offset mismatch");
static_assert(offsetof(UnitInitializationParameters, unitId) == 0x08,
              "UnitInitializationParameters::unitId offset mismatch");
static_assert(offsetof(UnitInitializationParameters, formationId) == 0x0C,
              "UnitInitializationParameters::formationId offset mismatch");
static_assert(offsetof(UnitInitializationParameters, cityId) == 0x10,
              "UnitInitializationParameters::cityId offset mismatch");
static_assert(offsetof(UnitInitializationParameters, doNotName) == 0x18,
              "UnitInitializationParameters::doNotName offset mismatch");
static_assert(offsetof(UnitInitializationParameters, startsLevied) == 0x19,
              "UnitInitializationParameters::startsLevied offset mismatch");
static_assert(offsetof(UnitInitializationParameters, pad) == 0x1A,
              "UnitInitializationParameters::pad offset mismatch");

// GameCore::Trade::Route (112 B / 0x70 B binary layout)
struct TradeRouteRaw {
    int32_t        id                = -1;  // +0x00 m_iID
    int32_t        startTurn         = -1;  // +0x04 m_iStartTurn
    ComponentID    traderUnit        = {};  // +0x08 m_kTraderUnit
    PlayerCityId   origin            = {};  // +0x10 m_Origin (pad carries kComponentTypeCity)
    PlayerCityId   destination       = {};  // +0x18 m_Destination (pad carries kComponentTypeCity)
    int32_t        resourceType      = -1;  // +0x20 m_eResourceType
    int32_t        resourceQuantity  = 0;   // +0x24 m_iResourceQuantity
    EastlVecHeader originYields      = {};  // +0x28 m_axOriginYields (eastl::vector<FixedPointT<8>>)
    EastlVecHeader destinationYields = {};  // +0x48 m_axDestinationYields (eastl::vector<FixedPointT<8>>)
    uint8_t        finalizing        = 0u;  // +0x68 m_bFinalizing
    uint8_t        pad[7]            = {};  // +0x69 tail padding
};
static_assert(sizeof(TradeRouteRaw) == 0x70, "TradeRouteRaw must be 112 bytes");
static_assert(alignof(TradeRouteRaw) == 8, "TradeRouteRaw must be 8-byte aligned");
static_assert(offsetof(TradeRouteRaw, id) == 0x00, "TradeRouteRaw::id offset mismatch");
static_assert(offsetof(TradeRouteRaw, startTurn) == 0x04, "TradeRouteRaw::startTurn offset mismatch");
static_assert(offsetof(TradeRouteRaw, traderUnit) == 0x08, "TradeRouteRaw::traderUnit offset mismatch");
static_assert(offsetof(TradeRouteRaw, origin) == 0x10, "TradeRouteRaw::origin offset mismatch");
static_assert(offsetof(TradeRouteRaw, destination) == 0x18, "TradeRouteRaw::destination offset mismatch");
static_assert(offsetof(TradeRouteRaw, resourceType) == 0x20, "TradeRouteRaw::resourceType offset mismatch");
static_assert(offsetof(TradeRouteRaw, resourceQuantity) == 0x24, "TradeRouteRaw::resourceQuantity offset mismatch");
static_assert(offsetof(TradeRouteRaw, originYields) == 0x28, "TradeRouteRaw::originYields offset mismatch");
static_assert(offsetof(TradeRouteRaw, destinationYields) == 0x48, "TradeRouteRaw::destinationYields offset mismatch");
static_assert(offsetof(TradeRouteRaw, finalizing) == 0x68, "TradeRouteRaw::finalizing offset mismatch");
static_assert(offsetof(TradeRouteRaw, pad) == 0x69, "TradeRouteRaw::pad offset mismatch");

}  // namespace civ6_xp2_abi
