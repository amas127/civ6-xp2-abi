#pragma once

// Clean-room C++17 ABI definitions for Civilization VI: Gathering Storm (XP2)
// single-player modding interoperability (x86-64; tested on build 1.0.12.74).
//
// Design constraints:
//   - Pure C++17 constexpr header: zero Windows headers, zero STL, zero runtime logic,
//     zero static destructors, zero machine-code bytes.

#include <cstddef>
#include <cstdint>

namespace civ6_xp2_abi {

static_assert(sizeof(void*) == 8, "civ6_xp2_abi targets the 64-bit x86-64 GameCore_XP2 ABI");

// Currently tested/verified GameCore_XP2 build version (multi-version target).
inline constexpr const char* kTestedBuildVersion = "1.0.12.74";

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
inline constexpr std::size_t kCityId      = 0x00C;  // int32_t owning city ID
inline constexpr std::size_t kDistrictId  = 0x010;  // int32_t district ID on plot
inline constexpr std::size_t kOwner       = 0x01C;  // int8_t owning player ID
inline constexpr std::size_t kPoolStride  = 0x028;  // sizeof(CityAttributes pool slot)
inline constexpr std::size_t kPoolDataOff = 0x008;  // payload offset inside pool slot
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
inline constexpr std::size_t kMaxPlayers       = 64;     // fixed player slot capacity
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

// ---------------------------------------------------------------------------
// Shared POD ABI structs
// ---------------------------------------------------------------------------

inline constexpr uint16_t kComponentTypeInvalid  = 0;
inline constexpr uint16_t kComponentTypeUnit     = 1;
inline constexpr uint16_t kComponentTypeCity     = 2;
inline constexpr uint16_t kComponentTypeDistrict = 3;

struct ComponentID {
    int16_t  playerId      = -1;  // +0x00 (-1 = invalid)
    uint16_t componentType = 0;   // +0x02 (kComponentType*)
    int32_t  id            = -1;  // +0x04 (-1 = invalid)
};
static_assert(sizeof(ComponentID) == 8, "ComponentID must be 8 bytes");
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

}  // namespace civ6_xp2_abi
