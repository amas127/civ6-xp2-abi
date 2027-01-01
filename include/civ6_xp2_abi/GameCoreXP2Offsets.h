#pragma once

// Clean-room C++20 struct field offsets, layout constants, enum values, bitmasks,
// and precomputed MakeHash constants for Civilization VI: Gathering Storm (XP2)
// single-player modding interoperability (x86-64; tested on build 1.0.12.74).
//
// Scope & versioning:
//   - Targets Civilization VI: Gathering Storm (XP2, x86-64) across versions;
//     the current offset table is tested and verified on build 1.0.12.74.
//   - Offsets already defined in GameCoreXP2Abi.h are aliased rather than duplicated.
//
// Design constraints:
//   - Pure C++20 constexpr header: zero Windows headers, zero STL, zero runtime logic,
//     zero static destructors, zero machine-code bytes, zero function RVAs.

#include "civ6_xp2_abi/CivHash.h"
#include "civ6_xp2_abi/GameCoreXP2Abi.h"
#include <cstddef>
#include <cstdint>

namespace civ6_xp2_abi::offsets {

// --- Engine-Wide Limits, Numeric Scaling & Shared ABI Constants ---
using civ6_xp2_abi::kMaxPlayers;
using civ6_xp2_abi::kMaxNormalPlayers;
using civ6_xp2_abi::kFreeCityPlayerId;
using civ6_xp2_abi::kBarbarianPlayerId;
using civ6_xp2_abi::kFixedPointShift;
using civ6_xp2_abi::kFixedPointScale;
using civ6_xp2_abi::kBuildQueueCapacity;
using civ6_xp2_abi::kMaxDiploVisLevel;
using civ6_xp2_abi::kTypedVariantTypeInt32;
using civ6_xp2_abi::kTypedVariantTypeUInt32;
using civ6_xp2_abi::kTypedVariantArrayBit;
using civ6_xp2_abi::kTypedVariantFlagsArrayMask;
using civ6_xp2_abi::kRefCountVtblDestroySlot;
using civ6_xp2_abi::kRefCountVtblDeleteThisSlot;

// --- Component Types ---
using civ6_xp2_abi::kComponentTypeInvalid;
using civ6_xp2_abi::kComponentTypeUnit;
using civ6_xp2_abi::kComponentTypeCity;
using civ6_xp2_abi::kComponentTypeDistrict;

// --- Generic Container, Request & VariantMap Layouts ---
inline constexpr std::size_t kOffListNodeValue              = 0x000; // T* element inside intrusive CivList node
inline constexpr std::size_t kOffListNodeNext               = player::kListNext; // next* inside intrusive CivList node
inline constexpr std::size_t kOffTypesVecCount              = 0x010; // uint32_t size inside TypesVecHeader (24 B)
inline constexpr std::size_t kUnitOpReqSize                 = 0x040; // sizeof(Unit::Operations::Request) = 64 B
inline constexpr std::size_t kCityOpReqSize                 = 0x040; // sizeof(City::Operations::Request) = 64 B
inline constexpr std::size_t kOffOpReqOp                    = 0x000; // int32_t op/cmd id (init -1)
inline constexpr std::size_t kOffOpReqSub                   = 0x004; // int32_t sub id (init -1)
inline constexpr std::size_t kOffOpReqParamsPtr             = 0x008; // shared_ptr _Ptr
inline constexpr std::size_t kOffOpReqParamsRep             = 0x010; // shared_ptr _Rep (MsvcRefCountBaseHeader*)
inline constexpr std::size_t kOffMoveToParamsModifiers      = 0x008; // uint32_t m_eMoveModifiers inside MoveTo SharedParameters (0x66CECA / 0x66D32C)
inline constexpr uint32_t    kMoveToModifierAttack          = 0x10u; // MOVE_TO_ATTACK bit required by MoveTo::Update (0x66D32C) for Combat::Manager::AttackInto
inline constexpr std::size_t kOffCityOpReqInsertMode        = 0x020; // int32_t m_eInsertMode (default 3)
inline constexpr std::size_t kOffCityOpReqInsertLoc         = 0x024; // int32_t m_iInsertLocation (default -1)
inline constexpr std::size_t kOffCityOpReqSecondLoc         = 0x028; // int32_t m_iSecondLocation (default -1)
inline constexpr std::size_t kVariantVecMapSize             = 0x100; // buffer size for Data::TypedVariantVectorMap (256 B)
inline constexpr std::size_t kOffVariantVecMapBegin         = 0x028; // const uint8_t* entry array begin
inline constexpr std::size_t kOffVariantVecMapEnd           = 0x030; // const uint8_t* entry array end
inline constexpr std::size_t kVariantVecMapEntryStride      = 0x020; // sizeof(VariantVectorMap entry) = 32 B
inline constexpr std::size_t kOffVariantEntryKeyHash        = 0x000; // uint32_t key hash inside entry
inline constexpr std::size_t kOffVariantEntryVar            = 0x008; // embedded Variant inside entry
inline constexpr std::size_t kOffVariantDataPtr             = 0x008; // const int32_t* array payload inside Variant
inline constexpr std::size_t kOffVariantElemSize            = 0x010; // uint32_t element byte size inside Variant
inline constexpr std::size_t kOffVariantCountField          = 0x014; // uint32_t packed count/flags inside Variant
inline constexpr uint32_t    kVariantCountMask              = 0x00FFFFFFu; // 24-bit element count mask at +0x14
inline constexpr std::size_t kVariantMapVtblFindSlot        = 12; // vt[12] (+0x60) const TypedVariant* FindVariant(uint32_t keyHash)
inline constexpr std::size_t kVariantMapVtblSetUInt32Slot   = 37; // vt[37] (+0x128) SetUInt32(uint32_t keyHash, uint32_t val)
inline constexpr std::size_t kVariantMapVtblSetInt32Slot    = 38; // vt[38] (+0x130) SetInt32(uint32_t keyHash, int32_t val)

// --- GameEffects::Requirement & Subject Interface ---
inline constexpr std::size_t kOffReqSubject                 = 0x040; // ISubject* m_pSubject inside GameEffects::Requirement
inline constexpr std::size_t kOffPlayerSubjectThunkAdj      = 0x008; // multiple-inheritance this-adjustment from IPlayerSubject to holder
inline constexpr std::size_t kSubjectVtblGetInterfaceSlot   = 2; // vt[2] (+0x10) void* GetInterface(const GUID*, bool)
inline constexpr std::size_t kSubjectHolderVtblGetPlayerSlot = 1; // vt[1] (+0x08) Player::Instance* GetPlayer()

// --- Game, Victory & GlobalParameters ---
inline constexpr std::size_t kOffGameCurrentTurn            = game::kCurrentTurn; // int32_t
inline constexpr std::size_t kOffGamePlayersMgr             = 0x240; // Player::Manager* (+0x2DA8 localPlayer, +0x2DAC localObserver)
inline constexpr std::size_t kOffGameMap                    = 0x248; // Map::Instance*
inline constexpr std::size_t kOffGameGlobalAi               = 0x250; // AI::GlobalAi*
inline constexpr std::size_t kOffGameVictoryMgr             = 0x258; // Game::VictoryManager*
inline constexpr std::size_t kOffGameEffects                = 0x260; // GameEffects::Instance*
inline constexpr std::size_t kOffGameSummary                = 0x268; // GameSummary::Instance*
inline constexpr std::size_t kOffGameContextParent          = 0x270; // Context::Instance*
inline constexpr std::size_t kOffGameInitialized            = 0x2A4; // uint8_t m_bInitialized
inline constexpr std::size_t kOffVictoryWinningTeam         = 0x004; // int32_t (-1 = ongoing)
inline constexpr std::size_t kOffGameMaxTurns               = 0x0D8; // int32_t m_iMaxTurns inside Game::Instance
inline constexpr std::size_t kOffGlobalParamGwArtLock       = 0x3B4; // int32_t GREATWORK_ART_LOCK_TIME (default 10)
inline constexpr std::size_t kOffGlobalParamWcInitEra       = 0x7B0; // int32_t WORLD_CONGRESS_INITIAL_ERA (default 2 = Medieval)
inline constexpr std::size_t kOffGlobalParamWcMinSpec       = 0x7BC; // int32_t WORLD_CONGRESS_MIN_TIME_BETWEEN_SPECIAL_SESSIONS (default 15)
inline constexpr std::size_t kOffVictoryWinningType         = 0x008; // int32_t m_eWinningVictoryType inside Game::VictoryManager
inline constexpr std::size_t kOffGlobalParamEmergFavor      = 0x348; // int32_t FAVOR_COST_FOR_EMERGENCY (default 30)
inline constexpr std::size_t kOffGlobalParamRequestFavor    = 0x34C; // int32_t FAVOR_COST_FOR_REQUEST (default 20)
inline constexpr std::size_t kOffGlobalParamNextEraCountdown = 0x524; // int32_t NEXT_ERA_TURN_COUNTDOWN (default 10)
inline constexpr std::size_t kOffGlobalParamCityMaxBuyPlot  = 0x124; // int32_t CITY_MAX_BUY_PLOT_RANGE (default 3)
inline constexpr std::size_t kOffGlobalParamParadropLongRng = 0x548; // int32_t PARADROP_LONG_RANGE (default 12)
inline constexpr std::size_t kOffGlobalParamPantheonMinFaith = 0x5CC; // int32_t RELIGION_PANTHEON_MIN_FAITH (default 25)

// --- Map, Plot, CityAttributes & Visibility ---
inline constexpr std::size_t kOffMapWidth                   = map::kWidth; // int32_t
inline constexpr std::size_t kOffMapHeight                  = map::kHeight; // int32_t
inline constexpr std::size_t kOffMapWrapX                   = 0x040; // uint8_t
inline constexpr std::size_t kOffMapWrapY                   = 0x041; // uint8_t
inline constexpr std::size_t kOffMapLandPlotCount           = 0x100; // int32_t m_iLandPlots
inline constexpr std::size_t kOffMapOwnedPlotCount          = 0x118; // int32_t m_iOwnedPlots
inline constexpr std::size_t kOffMapPlotsData               = map::kPlotsData; // Plot::Instance* (stride 0x50)
inline constexpr std::size_t kOffMapUnits                   = 0x1D8; // embedded Map::UnitContainer
inline constexpr std::size_t kOffMapValuesPtr               = 0x280; // Map::InstanceValues* (+0x00 VisMgr, +0x60 Areas, +0xC8 Landmasses, +0x368 Continents, +0x3B0 Cities)
inline constexpr std::size_t kOffMapValuesVisMgr            = 0x000; // embedded Player::Visibility::Manager inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesAreas             = 0x060; // embedded Map::Areas inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesAreaBuilder       = 0x0B0; // embedded Map::AreaBuilder inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesLandmasses        = 0x0C8; // embedded Map::Landmasses inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesLandmassBuilder   = 0x118; // embedded Map::LandmassBuilder inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesContinents        = 0x368; // embedded Map::Continents inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesCityPlots         = 0x388; // embedded Map::CityPlots inside Map::InstanceValues
inline constexpr std::size_t kOffMapValuesCities            = 0x3B0; // embedded Map::Cities inside Map::InstanceValues
inline constexpr std::size_t kPlotStride                    = plot::kStride;
inline constexpr std::size_t kOffPlotAreaPtr                = 0x008; // Map::Area::Instance*
inline constexpr std::size_t kOffPlotLandmassPtr            = 0x010; // Map::Landmass::Instance*
inline constexpr std::size_t kOffPlotRegionPtr              = 0x018; // Map::Region::Instance*
inline constexpr std::size_t kOffPlotPropertiesPtr          = 0x020; // Data::TypedVariantKeyedContainer*
inline constexpr std::size_t kOffPlotX                      = plot::kX; // int16_t
inline constexpr std::size_t kOffPlotY                      = plot::kY; // int16_t
inline constexpr std::size_t kOffPlotTerrain                = 0x02C; // int16_t
inline constexpr std::size_t kOffPlotRiverEFlow             = 0x034; // int8_t m_eRiverEFlowDirection (-1 = none)
inline constexpr std::size_t kOffPlotRiverSEFlow            = 0x035; // int8_t m_eRiverSEFlowDirection (-1 = none)
inline constexpr std::size_t kOffPlotRiverSWFlow            = 0x036; // int8_t m_eRiverSWFlowDirection (-1 = none)
[[deprecated("0x035 is m_eRiverSEFlowDirection (-1 = none), not hills; use kPlotFlagHills on kOffPlotFlags (+0x3A) or rva::kPlotIsHills (0x060220)")]]
inline constexpr std::size_t kOffPlotIsHills                = 0x035; // DEPRECATED: actually m_eRiverSEFlowDirection
inline constexpr std::size_t kOffPlotRiverFlags             = 0x037; // int8_t m_iRiverCrossingCount (>0 => has river)
inline constexpr std::size_t kOffPlotRiverCrossingMask      = 0x038; // uint8_t m_cRiverCrossing edge bitmask
inline constexpr std::size_t kOffPlotCliffCrossingMask      = 0x039; // uint8_t m_cCliffCrossing edge bitmask
inline constexpr std::size_t kOffPlotFlags                  = 0x03A; // uint8_t bitfield (bit0=hills, bit3=impassable, bits4..6=river edges, bit7=NE cliff)
inline constexpr uint8_t     kPlotFlagHills                 = 0x01;  // bit 0 of kOffPlotFlags (+0x3A) => m_bHills (prefer rva::kPlotIsHills if terrain mutated)
inline constexpr uint8_t     kPlotFlagImpassable            = 0x08;  // bit 3 of kOffPlotFlags (+0x3A) => impassable
inline constexpr uint8_t     kPlotFlagNEOfRiver             = 0x10;  // bit 4 of kOffPlotFlags (+0x3A) => IsNEOfRiver
inline constexpr uint8_t     kPlotFlagWOfRiver              = 0x20;  // bit 5 of kOffPlotFlags (+0x3A) => IsWOfRiver
inline constexpr uint8_t     kPlotFlagNWOfRiver             = 0x40;  // bit 6 of kOffPlotFlags (+0x3A) => IsNWOfRiver
inline constexpr std::size_t kOffPlotFeature                = 0x03C; // int16_t
inline constexpr std::size_t kOffPlotFeatureLayoutIdx       = 0x03E; // uint16_t m_iFeatureLayoutIndex
inline constexpr std::size_t kOffPlotResource               = 0x040; // int16_t
inline constexpr std::size_t kOffPlotResourceCount          = 0x042; // uint16_t m_iResourceCount
inline constexpr std::size_t kOffPlotImprovement            = 0x044; // int16_t
inline constexpr std::size_t kOffPlotImprovementOwner       = 0x046; // int8_t m_eImprovementOwner (-1 = none)
inline constexpr std::size_t kOffPlotRouteEra               = 0x048; // int8_t m_eRouteEra (-1 = none)
inline constexpr std::size_t kOffPlotCachedAppeal           = 0x04A; // int16_t m_iAppeal (cached)
inline constexpr std::size_t kOffPlotUnitCount              = 0x04C; // int8_t m_iUnitCount
inline constexpr std::size_t kOffPlotPillaged               = 0x04D; // uint8_t bitfield (bit0=impr pillaged, bit1=route pillaged, bit3=starting plot, bit5=feature added)
inline constexpr uint8_t     kPlotFlagStartingPlot          = 0x08;  // bit 3 of kOffPlotPillaged (+0x4D) => IsStartingPlot
inline constexpr uint8_t     kPlotFlagFeatureAdded          = 0x20;  // bit 5 of kOffPlotPillaged (+0x4D) => HasFeatureBeenAdded
inline constexpr std::size_t kOffPlotVtblGetCityAttrs       = plot::kVtGetCityAttrs; // vtable byte offset +0x30
inline constexpr std::size_t kPlotVtblGetCityAttrsSlot      = plot::kVtGetCityAttrs / 8; // vt[6] (+0x30) GetCityAttributes
inline constexpr std::size_t kOffCityAttrWorkingCityId      = city_attr::kWorkingCityId; // int32_t working cityId inside Plot::CityAttributes
inline constexpr std::size_t kOffCityAttrValidDomains       = city_attr::kValidDomains;  // int16_t valid domain bitmask inside Plot::CityAttributes
inline constexpr std::size_t kOffCityAttrOwner              = city_attr::kOwner; // int8_t
inline constexpr std::size_t kOffCityAttrWonderType         = city_attr::kWonderType;    // int16_t wonder building type (-1 = none) inside Plot::CityAttributes
inline constexpr std::size_t kOffVisCurLayer                = 0x120; // struct { +0x08 count, +0x10 int16_t* }
inline constexpr std::size_t kOffVisLayerCount              = visibility_layer::kCount; // uint32_t inside VisibilityLayer
inline constexpr std::size_t kOffVisLayerVals               = visibility_layer::kVals; // const int16_t* inside VisibilityLayer
inline constexpr std::size_t kOffVisRevealedPtr             = 0x138; // uint8_t*
inline constexpr std::size_t kOffVisCount                   = 0x148; // uint32_t
inline constexpr std::size_t kOffCityAttrCityId             = city_attr::kCityId; // int32_t owning cityId inside Plot::CityAttributes
inline constexpr std::size_t kOffPlotContinent              = 0x030; // int32_t m_eContinentType (-1 if none/ocean)
inline constexpr uint8_t     kPlotFlagNEOfCliff             = 0x80; // bit 7 of kOffPlotFlags (+0x3A) => IsNEOfCliff
inline constexpr std::size_t kOffPlotCliffFlags             = 0x03B; // uint8_t cliff edge flags
inline constexpr uint8_t     kPlotCliffFlagW                = 0x01; // bit 0 of kOffPlotCliffFlags (+0x3B) => IsWOfCliff
inline constexpr uint8_t     kPlotCliffFlagNW               = 0x02; // bit 1 of kOffPlotCliffFlags (+0x3B) => IsNWOfCliff
inline constexpr std::size_t kOffPlotRouteType              = 0x047; // int8_t m_eRouteType (-1 = none)
inline constexpr uint8_t     kPlotPillagedFlagImpr          = 0x01; // bit 0 of kOffPlotPillaged (+0x4D) => improvement pillaged
inline constexpr uint8_t     kPlotPillagedFlagRoute         = 0x02; // bit 1 of kOffPlotPillaged (+0x4D) => route pillaged

// --- Climate & Coastal Lowlands ---
inline constexpr std::size_t kOffClimateData                = 0x0B0; // embedded ClimateData inside Game::Climate::Manager
inline constexpr std::size_t kOffClimateLastSeaChange       = 0x0A0; // int32_t ClimateChangeForLastSeaLevelEvent (mgr + 0x150)
inline constexpr std::size_t kOffClimateLastSeaSev          = 0x0B8; // int32_t SeverityForLastSeaLevelEvent (mgr + 0x168)
inline constexpr std::size_t kOffClimateTilesFlooded        = 0x0D0; // int32_t TilesFlooded (mgr + 0x180)
inline constexpr std::size_t kOffClimateTilesSubm           = 0x0E8; // int32_t TilesSubmerged (mgr + 0x198)
inline constexpr std::size_t kOffClimateCo2Mod              = 0x148; // int32_t CO2FootprintModifier (mgr + 0x1F8)
inline constexpr std::size_t kOffClimateDeforestType        = 0x160; // int32_t DeforestationType (mgr + 0x210)
inline constexpr std::size_t kOffClimateNextIceTurns        = 0x178; // int32_t NextIceLossTurns (mgr + 0x228)
inline constexpr std::size_t kOffClimateNextSeaTurns        = 0x190; // int32_t NextSeaLevelRiseTurns (mgr + 0x240)
inline constexpr std::size_t kOffTerrainLowlandModel        = 0x0A8; // embedded CoastalLowlandDataModel* inside live Map::Terrain::Manager
inline constexpr std::size_t kOffFeatMgrIManagerThunk       = 0x018; // multiple-inheritance this-adjustment from Map::Feature::Manager* to Map::Feature::IManager*
inline constexpr std::size_t kOffLowlandVecBegin            = lowland::kVecBegin; // const CoastalLowland* mpBegin inside CoastalLowlandDataModel
inline constexpr std::size_t kOffLowlandVecEnd              = lowland::kVecEnd; // const CoastalLowland* mpEnd
inline constexpr std::size_t kCoastalLowlandStride          = lowland::kStride; // sizeof(CoastalLowland) = 32 B
inline constexpr std::size_t kOffLowlandType                = lowland::kType; // int32_t m_eType
inline constexpr std::size_t kOffLowlandPlotIdx             = lowland::kPlotIdx; // int32_t m_iPlotIndex
inline constexpr std::size_t kOffLowlandFlooded             = lowland::kFlooded; // uint8_t m_bFlooded
inline constexpr std::size_t kOffLowlandSubmerged           = lowland::kSubmerged; // uint8_t m_bSubmerged
inline constexpr std::size_t kOffLowlandProtected           = lowland::kProtected; // uint8_t m_bProtected

// --- Player, Tech/Civic Queues, Culture, Trade & Treasury ---
inline constexpr std::size_t kOffCultureAnarchyEnd          = 0x108; // int32_t m_iAnarchyEndTurn (FAutoVar at +0xF8)
inline constexpr std::size_t kOffPlayerAiDiplomatic         = 0x660; // AI::Diplomatic* inside Player::Instance
inline constexpr std::size_t kOffPlayerEspionage            = 0x6F8; // Player::Espionage* inside Player::Instance
inline constexpr std::size_t kOffPlayerId                   = player::kId; // int32_t
inline constexpr std::size_t kOffPlayerIsAlive              = 0x258; // uint8_t
inline constexpr std::size_t kOffPlayerWasEverAlive         = 0x270; // uint8_t m_bWasEverAlive
inline constexpr std::size_t kOffPlayerIsTurnActive         = 0x288; // uint8_t
inline constexpr std::size_t kOffPlayerPropertiesMap        = 0x528; // embedded Data::TypedVariantMap
inline constexpr std::size_t kOffPlayerAiMilitary           = 0x680; // AI::Military*
inline constexpr std::size_t kOffPlayerInfluenceMap         = 0x6B8; // AI::InfluenceMap*
inline constexpr std::size_t kOffPlayerTrade                = 0x6C0; // Player::Trade*
inline constexpr std::size_t kOffPlayerUnits                = player::kUnits; // Player::Units*
inline constexpr std::size_t kOffPlayerCities               = player::kCities; // Player::Cities*
inline constexpr std::size_t kOffPlayerDiplomacy            = 0x6E0; // Player::Diplomacy*
inline constexpr std::size_t kOffPlayerDistricts            = player::kDistricts; // Player::Districts*
inline constexpr std::size_t kOffPlayerCulture              = player::kCulture; // Player::Culture*
inline constexpr std::size_t kOffPlayerResources            = 0x700; // Player::Resources*
inline constexpr std::size_t kOffPlayerScoring              = 0x708; // Player::Scoring*
inline constexpr std::size_t kOffPlayerStats                = player::kStats; // Player::Stats*
inline constexpr std::size_t kOffPlayerTechs                = player::kTechs; // Player::Techs*
inline constexpr std::size_t kOffPlayerEras                 = 0x738; // Player::Eras*
inline constexpr std::size_t kOffPlayerGreatPeoplePts       = 0x740; // Player::GreatPeoplePoints*
inline constexpr std::size_t kOffPlayerInfluence            = 0x748; // Player::Influence*
inline constexpr std::size_t kOffPlayerWMDs                 = 0x758; // Player::WMDs*
inline constexpr std::size_t kOffPlayerTreasury             = 0x780; // Player::Treasury*
inline constexpr std::size_t kOffPlayerIsInitialized        = 0x83A; // uint8_t m_bInitialized
inline constexpr std::size_t kOffTradeOutgoingCap           = 0x0A0; // int32_t m_iOutgoingRouteCapacity
inline constexpr std::size_t kOffTreasuryGoldFixed          = 0x0A8; // int32_t (FixedPoint / 256)
inline constexpr std::size_t kOffListHead                   = player::kListHead; // Linked list node* (node+0x00=T*, node+0x10=next)
inline constexpr std::size_t kPlayerOpReqSize               = 0x050; // sizeof(GameCore::Player::Operations::Request) = 80 B
inline constexpr std::size_t kOffPlayerOpReqOp              = 0x000; // uint32_t m_eOperation (init 0xFFFFFFFF)
inline constexpr std::size_t kOffPlayerOpReqMode            = 0x004; // int32_t m_eInsertMode (init 2 = VALUE_APPEND)
inline constexpr std::size_t kOffPlayerOpReqParams          = 0x008; // Data::TypedVariantVectorMap m_kParams
inline constexpr std::size_t kOffCultureLifetimeCult        = 0x598; // int32_t lifetime culture (FixedPointT<8>) inside Player::Culture
inline constexpr std::size_t kOffCultureStaycationers       = 0x5B0; // int32_t m_iStaycationers (FAutoVar at +0x5A0)
inline constexpr std::size_t kOffCultureTouristsFromBegin   = 0x5F8; // int32_t* m_aTouristsFrom.mpBegin (eastl::vector<int32_t>, FAutoVar at +0x5E8)
inline constexpr std::size_t kOffCultureTouristsFromEnd     = 0x600; // int32_t* m_aTouristsFrom.mpEnd
inline constexpr std::size_t kOffCultureCurrentGovt         = 0x0C0; // int32_t m_eCurrentGovernment (-1 = none) inside Player::Culture
inline constexpr std::size_t kOffCulturePolicySlotsVec      = 0x1A0; // CivVector<PolicySlot> (data@+0x1A0, cap@+0x1A8, count@+0x1B0)
inline constexpr std::size_t kPolicySlotStride              = 0x008; // sizeof(PolicySlot) = 8 B
inline constexpr std::size_t kOffPolicySlotType             = 0x000; // int32_t m_eSlotType (GovernmentSlotTypes)
inline constexpr std::size_t kOffPolicySlotPolicy           = 0x004; // int32_t m_ePolicy (PolicyTypes, -1 = empty)
inline constexpr std::size_t kOffTreasuryAmenBankrupt       = 0x120; // int32_t bankruptcy amenities lost inside Player::Treasury (player + 0x780)
inline constexpr std::size_t kTradeRouteStride              = 0x070; // sizeof(GameCore::Trade::Route) = 112 B (0x38F17A)
inline constexpr std::size_t kOffTradeRouteId               = 0x000; // int32_t m_iID inside GameCore::Trade::Route (0x393DD0)
inline constexpr std::size_t kOffTradeRouteStartTurn        = 0x004; // int32_t m_iStartTurn inside GameCore::Trade::Route (0x393DD0)
inline constexpr std::size_t kOffTradeRouteTraderUnit       = 0x008; // ComponentID m_kTraderUnit inside GameCore::Trade::Route (0x393DD0)
inline constexpr std::size_t kOffTradeRouteTraderUnitId     = 0x00C; // int32_t m_kTraderUnitID.id inside GameCore::Trade::Route
inline constexpr std::size_t kOffTradeRouteOrigin           = 0x010; // PlayerCityId m_Origin inside GameCore::Trade::Route (0x393DD0)
inline constexpr std::size_t kOffTradeRouteDestination      = 0x018; // PlayerCityId m_Destination inside GameCore::Trade::Route (0x393DD0)
inline constexpr std::size_t kOffTradeRouteResourceType     = 0x020; // int32_t m_eResourceType inside GameCore::Trade::Route (0x393E80)
inline constexpr std::size_t kOffTradeRouteResourceQty      = 0x024; // int32_t m_iResourceQuantity inside GameCore::Trade::Route (0x393E80)
inline constexpr std::size_t kOffTradeRouteOriginYields     = 0x028; // EastlVecHeader m_axOriginYields inside GameCore::Trade::Route
inline constexpr std::size_t kOffTradeRouteDestYields       = 0x048; // EastlVecHeader m_axDestinationYields inside GameCore::Trade::Route
inline constexpr std::size_t kOffTradeRouteFinalizing       = 0x068; // uint8_t m_bFinalizing inside GameCore::Trade::Route
inline constexpr std::size_t kOffPlayerMgrAliveMajorBegin   = congress::kPmAliveBegin; // int32_t* alive major player IDs begin inside Player::Manager
inline constexpr std::size_t kOffPlayerMgrAliveMajorEnd     = congress::kPmAliveEnd;   // int32_t* alive major player IDs end inside Player::Manager
inline constexpr std::size_t kOffPlayerMgrLocalPlayer       = 0x2DA8; // int32_t m_eLocalPlayer inside Player::Manager (0x3069E3 / 0x63D207)
inline constexpr std::size_t kOffPlayerMgrLocalObserver     = 0x2DAC; // int32_t m_eLocalObserver inside Player::Manager (0x3069D0 / 0x63D1F7)
inline constexpr std::size_t kOffPlayerTechsQueueData       = 0x0E0; // const int32_t* m_pData contiguous tech queue inside Player::Techs
inline constexpr std::size_t kOffPlayerTechsQueueSize       = 0x0F0; // uint32_t m_iSize tech queue count inside Player::Techs
inline constexpr std::size_t kOffPlayerCultureQueueData     = 0x408; // const int32_t* m_pData contiguous civic queue inside Player::Culture
inline constexpr std::size_t kOffPlayerCultureQueueSize     = 0x418; // uint32_t m_iSize civic queue count inside Player::Culture

// --- Religion, Artifacts, Great Works & Great People ---
inline constexpr std::size_t kOffPlayerRelBeliefsEarn       = 0x0F8; // int32_t m_iNumBeliefsEarned (FAutoVar at +0xE8)
inline constexpr std::size_t kOffGameRelPantheonCost        = 0x0E8; // int32_t m_iPantheonFaithCost (Online: 12, Standard: 25)
inline constexpr std::size_t kOffGameArtifactsVec           = 0x0B8; // eastl::vector<Artifact> {begin, end}, stride 0x1C
inline constexpr std::size_t kArtifactEntryStride           = 0x01C; // sizeof(Game::Artifact) = 28 B
inline constexpr std::size_t kOffArtifactType               = 0x000; // int32_t ArtifactType (1=GoodyHut, 2=BarbCamp, 5=HeroicRelic)
inline constexpr std::size_t kOffArtifactActingPid          = 0x00C; // int32_t acting player ID
inline constexpr std::size_t kOffArtifactTargetPid          = 0x014; // int32_t target player ID
inline constexpr std::size_t kOffPlayerReligion             = 0x720; // Player::Religion*
inline constexpr std::size_t kOffReligionFaithFixed         = 0x0B0; // int32_t (FixedPoint / 256)
inline constexpr std::size_t kOffGpPastTimelineBegin        = 0x0D0; // m_aPastTimeline begin inside Game::GreatPeople (stride 0x18)
inline constexpr std::size_t kOffGpPastTimelineEnd          = 0x0D8; // m_aPastTimeline end inside Game::GreatPeople
inline constexpr std::size_t kGpTimelineEntryStride         = 0x018; // sizeof(GreatPeople::PastTimelineEntry) = 24 B
inline constexpr std::size_t kOffGpTimelineIndiv            = 0x000; // int32_t individual index
inline constexpr std::size_t kOffGpTimelineClass            = 0x004; // int32_t great person class index
inline constexpr std::size_t kOffGpTimelineEra              = 0x008; // int32_t era index
inline constexpr std::size_t kOffGameCultureGwBegin         = 0x118; // const Game::GreatWork* mpBegin (inside Game::Culture FAutoVar at +0x108)
inline constexpr std::size_t kOffGameCultureGwEnd           = 0x120; // const Game::GreatWork* mpEnd
inline constexpr std::size_t kGameGreatWorkStride           = 0x018; // sizeof(Game::GreatWork) = 24 B
inline constexpr std::size_t kOffGameGwType                 = 0x000; // int32_t m_eType (GreatWorkTypes index)
inline constexpr std::size_t kOffGameGwPlayer               = 0x004; // int32_t m_ePlayer (PlayerTypes creator/origin)
inline constexpr std::size_t kOffGameGwTurnCreated          = 0x008; // int32_t m_iTurnCreated
inline constexpr std::size_t kOffGameGwCreatorName          = 0x010; // const char* m_szGreatPersonName
inline constexpr std::size_t kOffGameRelDataBegin           = 0x0B8; // const Game::ReligionData* mpBegin (inside Game::Religion FAutoVar at +0xA8)
inline constexpr std::size_t kOffGameRelDataEnd             = 0x0C0; // const Game::ReligionData* mpEnd
inline constexpr std::size_t kGameRelDataStride             = 0x090; // sizeof(Game::ReligionData) = 144 B
inline constexpr std::size_t kOffRelDataReligion            = 0x000; // int32_t m_eReligion
inline constexpr std::size_t kOffRelDataFounder             = 0x004; // int32_t m_eFounder (PlayerTypes)
inline constexpr std::size_t kOffRelDataTurnFounded         = 0x008; // int32_t m_iTurnFounded
inline constexpr std::size_t kOffRelDataHolyCityCoord       = 0x00C; // PlotCoord m_kHolyCityLocation ({int32_t x, int32_t y})
inline constexpr std::size_t kOffRelDataBeliefsBegin        = 0x020; // const int32_t* m_Beliefs.begin (eastl::vector<int32_t>, stride 4)
inline constexpr std::size_t kOffRelDataBeliefsEnd          = 0x028; // const int32_t* m_Beliefs.end
inline constexpr std::size_t kOffPlayerRelHolyCoord         = 0x128; // PlotCoord inside Player::Religion (FAutoVar at +0x118)

// --- Governors, Eras, Influence & City-State Quests ---
inline constexpr std::size_t kOffGameErasCurrentEra         = 0x0B8; // int32_t global world era index
inline constexpr std::size_t kOffGameErasCurrentEraStart    = 0x0D0; // int32_t m_iCurrentEraStartTurn inside Game::Eras (FAutoVar at +0xC0; 0x1E5B80/0x1E5C30/0x08F8A1)
inline constexpr std::size_t kOffGameErasNextCountdown      = 0x0E8; // int32_t m_iNextEraCountdown inside Game::Eras (FAutoVar at +0xD8; -1 inactive, 9..0 active; 0x1E5360/0x08F8DB)
inline constexpr std::size_t kOffGameErasChoicesVec         = 0x2E0; // eastl::vector<PlayerChoices> (stride 0x68, +0x00 = eastl::vector<int32_t>)
inline constexpr std::size_t kGameErasChoiceStride          = 0x068;
inline constexpr std::size_t kOffGovPoints                  = 0x118; // int32_t m_iGovernorPoints
inline constexpr std::size_t kOffGovInstType                = 0x004; // int32_t m_eGovernorType
inline constexpr std::size_t kOffGovInstEstablished         = 0x034; // uint8_t m_bEstablished
inline constexpr std::size_t kOffInfluenceTokensGive        = 0x130; // int32_t m_iTokensToGive
inline constexpr std::size_t kOffQuestsDataBegin            = 0x0D0; // const QuestData* m_vCurrentQuestData.begin (FAutoVar at +0xC0)
inline constexpr std::size_t kOffQuestsDataEnd              = 0x0D8; // const QuestData* m_vCurrentQuestData.end
inline constexpr std::size_t kQuestDataStride               = 0x024; // sizeof(QuestData) = 36 B
inline constexpr std::size_t kOffQuestState                 = 0x000; // int32_t m_eState (0=None, 1=Active, 2=Completed, 3=Cancelled)
inline constexpr std::size_t kOffQuestClientPlayer          = 0x004; // int32_t m_eClientPlayer (City-State giver)
inline constexpr std::size_t kOffQuestTargetPlayer          = 0x008; // int32_t m_eTargetPlayer (Major civ recipient)
inline constexpr std::size_t kOffQuestType                  = 0x00C; // int32_t m_eQuestType (QuestTypes def index)
inline constexpr std::size_t kOffQuestStartTurn             = 0x014; // int32_t m_iStartTurn
inline constexpr std::size_t kOffQuestEndTurn               = 0x018; // int32_t m_iEndTurn
inline constexpr std::size_t kOffQuestTargetParam           = 0x01C; // int32_t m_iTargetParam (unified target def index; -1 if unparameterized)
inline constexpr std::size_t kOffInfluencePtsEarnedFixed    = 0x0B8; // int32_t m_xPointsEarned (FixedPointT<8> / 256.0f; FAutoVar at +0xA8)
inline constexpr std::size_t kOffInfluencePtsThreshold      = 0x100; // int32_t m_iPointsThreshold (plain int32_t; FAutoVar at +0xF0)
inline constexpr std::size_t kOffInfluenceTokensPerThr      = 0x118; // int32_t m_iTokensPerThreshold (plain int32_t; FAutoVar at +0x108)
inline constexpr std::size_t kOffGovInstAssignedCityId      = 0x010; // ComponentID inside Governor::Instance ({int16_t pid, uint16_t type=2, int32_t cid}; pid==-1 if unassigned)
inline constexpr std::size_t kOffGameErasThresholdsBegin    = 0x310; // eastl::vector<PlayerThresholds>::mpBegin inside Game::Eras
inline constexpr std::size_t kOffGameErasThresholdsEnd      = 0x318; // eastl::vector<PlayerThresholds>::mpEnd inside Game::Eras
inline constexpr std::size_t kSizeEraPlayerThresholds       = 0x030; // sizeof(Game::Eras::PlayerThresholds) = 48 B

// --- Diplomacy, Deals & Espionage ---
inline constexpr std::size_t kOffEspCapturedBegin           = 0x108; // CapturedSpy* begin inside Player::Espionage
inline constexpr std::size_t kOffEspCapturedEnd             = 0x110; // CapturedSpy* end inside Player::Espionage
inline constexpr std::size_t kEspCapturedStride             = 0x030; // sizeof(Player::CapturedSpy) = 48 B; +0x00 = originalOwnerPid
inline constexpr std::size_t kOffDiploActHash               = 0x008; // uint32_t actionTypeHash inside Diplomacy::Action::Instance
inline constexpr std::size_t kOffDiploActSubHash            = 0x00C; // uint32_t subtypeHash inside Diplomacy::Action::Instance
inline constexpr std::size_t kOffDiploActFrom               = 0x010; // int32_t fromPlayerId
inline constexpr std::size_t kOffDiploActTo                 = 0x014; // int32_t toPlayerId
inline constexpr std::size_t kOffDiploActFlag               = 0x028; // uint8_t bSet flag on Delegation/Embassy/Friend/Renew
inline constexpr std::size_t kOffDealPlayer1                = 0x004; // int32_t m_ePlayer1 inside Deal::Instance
inline constexpr std::size_t kOffDealPlayer2                = 0x008; // int32_t m_ePlayer2 inside Deal::Instance
inline constexpr std::size_t kOffDealItemsBegin             = 0x010; // Deal::Item** begin inside Deal::Instance
inline constexpr std::size_t kOffDealItemsEnd               = 0x018; // Deal::Item** end inside Deal::Instance
inline constexpr std::size_t kOffDealItemDuration           = 0x024; // int32_t m_iDuration inside Deal::Item::Instance
inline constexpr std::size_t kOffDealItemFromPlayer         = 0x028; // int32_t m_iFromPlayerId inside Deal::Item::Instance
inline constexpr std::size_t kOffDealItemToPlayer           = 0x02C; // int32_t m_iToPlayerId inside Deal::Item::Instance
inline constexpr std::size_t kOffDiploVisLevelsPtr          = 0x1B8; // int32_t* visLevels[otherPid] inside Player::Diplomacy
inline constexpr std::size_t kOffEspSpyCapacity             = 0x0F0; // int32_t m_iSpyCapacity inside Player::Espionage
inline constexpr std::size_t kOffDealItemEnactedTurn        = 0x020; // int32_t m_iEnactedTurn (endTurn = m_iEnactedTurn + m_iDuration)
inline constexpr std::size_t kDealItemVtblDtorSlot          = 0;  // vt[0]  (+0x00) scalar deleting destructor(void*, int32_t)
inline constexpr std::size_t kDealItemVtblGetTypeSlot       = 1;  // vt[1]  (+0x08) uint32_t GetType() const
inline constexpr std::size_t kDealItemVtblGetSubTypeSlot    = 2;  // vt[2]  (+0x10) int32_t GetSubType() const
inline constexpr std::size_t kDealItemVtblSetSubTypeSlot    = 3;  // vt[3]  (+0x18) void SetSubType(int32_t)
inline constexpr std::size_t kDealItemVtblGetAmountSlot     = 6;  // vt[6]  (+0x30) int32_t GetAmount() const
inline constexpr std::size_t kDealItemVtblSetAmountSlot     = 7;  // vt[7]  (+0x38) void SetAmount(int32_t)
inline constexpr std::size_t kDealItemVtblGetMaxAmountSlot  = 8;  // vt[8]  (+0x40) int32_t GetMaxAmount() const
inline constexpr std::size_t kDealItemVtblGetValTypeSlot    = 10; // vt[10] (+0x50) const TypedVariant* GetValueType() const
inline constexpr std::size_t kDealItemVtblSetValTypeSlot    = 11; // vt[11] (+0x58) void SetValueType(const TypedVariant*)
inline constexpr std::size_t kDealItemVtblIsMutualSlot      = 15; // vt[15] (+0x78) bool IsMutual() const
inline constexpr std::size_t kDealItemVtblIsExpiredSlot     = 16; // vt[16] (+0x80) bool IsExpired() const
inline constexpr std::size_t kDealItemVtblGetParamsSlot     = 31; // vt[31] (+0xF8) const TypedVariantMap* GetParameters() const
inline constexpr std::size_t kDealItemVtblEditParamsSlot    = 32; // vt[32] (+0x100) TypedVariantMap* EditParameters()
inline constexpr std::size_t kOffDealIsDemand               = 0x00D; // uint8_t m_bIsDemand inside Deal::Instance
inline constexpr std::size_t kOffDealItemId                 = 0x010; // uint32_t m_iID inside Deal::Item::Instance
inline constexpr std::size_t kOffDealItemLocked             = 0x08A; // uint8_t m_bLocked inside Deal::Item::Instance
inline constexpr std::size_t kOffDealItemUnacceptable       = 0x08B; // uint8_t m_bUnacceptable inside Deal::Item::Instance

// --- World Congress & Emergencies ---
inline constexpr std::size_t kOffResTargetPtr               = congress::kResTargetPtr; // ResolutionTargetBase* inside Congress::Resolution
inline constexpr std::size_t kOffResTargetPossBase          = congress::kTargetPossBase; // CivVector<int32_t> m_aPossibleTargets[64] (stride 24)
inline constexpr std::size_t kResTargetPossStride           = congress::kTargetPossStride; // sizeof(TypesVecHeader) = 24 B
inline constexpr std::size_t kOffDiscTargetPlayer           = 0x00C; // int32_t m_eTargetPlayer inside Congress::Discussion
inline constexpr std::size_t kOffDiscType                   = 0x138; // int32_t m_eDiscussionType inside Congress::Discussion
inline constexpr std::size_t kOffVotingRestrictFlags        = 0x030; // uint8_t bit0=NoUpvote, bit1=NoDownvote
inline constexpr uint8_t     kVotingRestrictNoUpvote        = 0x01;  // bit 0 of kOffVotingRestrictFlags
inline constexpr uint8_t     kVotingRestrictNoDownvote      = 0x02;  // bit 1 of kOffVotingRestrictFlags
inline constexpr uint32_t    kCongressRestrictionNone       = 0xFFFFFFFFu; // unblocked sentinel from GetDiscussionsToDecideOn
inline constexpr std::size_t kOffCongressAccumStartVotes    = 0x0B8; // int32_t m_iAccumulateStartVotes
inline constexpr std::size_t kOffCongressLastNormalTurn     = 0x0D0; // int32_t m_iLastNormalSession (-1 if none held yet)
inline constexpr std::size_t kOffCongressLastSpecialTurn    = 0x0E8; // int32_t m_iLastSpecialSession (-1 if none)
inline constexpr std::size_t kOffCongressEstablishedTurn    = 0x100; // int32_t m_iEstablishedTurns
inline constexpr std::size_t kOffCongressResolutionsVec     = 0x118; // CivVector<Resolution> m_Resolutions (stride 0x218)
inline constexpr std::size_t kOffCongressOldResVec          = 0x190; // IndexList<Resolution> m_LastResolutionsOfTypes (stride 0x218)
inline constexpr std::size_t kCongressResolutionStride      = 0x218; // sizeof(Congress::Resolution)
inline constexpr std::size_t kOffResType                    = 0x000; // int32_t m_eResolutionType
inline constexpr std::size_t kOffResChosenOptions           = congress::kResChoices; // int32_t m_aChosenOption[64]
inline constexpr std::size_t kOffResWinningPlayer           = congress::kResWinPlayer; // int32_t m_eWinningPlayer (-1 if none/uncomputed)
inline constexpr std::size_t kOffResTargetFinalTarget       = 0x008; // int32_t m_eFinalTarget inside all 16 Resolution*Target subclasses
inline constexpr std::size_t kOffResTargetChosenArr         = congress::kTargetChosenArr; // uint32_t m_aChosenTarget[64] inside Resolution*Target
inline constexpr std::size_t kResTargetVtblStride           = 0x178; // 47 qwords between consecutive Resolution*Target vtables
inline constexpr std::size_t kResTargetClassCount           = 16; // 16 concrete Resolution*Target subclasses
inline constexpr int32_t     kResTargetTypePlayer           = 0;  // static_cast<int32_t>(ResolutionTargetType::Player); 0x9F6A00 + 0 * 0x178
inline constexpr std::size_t kResTargetVtblGetResolutionTypeSlot = 0; // vt[0] (+0x000) const char* GetResolutionTypeString() const
inline constexpr std::size_t kResTargetVtblGetTargetTypeSlot = 1; // vt[1]  (+0x008) [SRET] String GetTargetTypeString() const
inline constexpr std::size_t kResTargetVtblFindResolutionOptionsSlot = 3; // vt[3] (+0x018) void FindResolutionOptions(const Congress::Manager&, int32_t)
inline constexpr std::size_t kResTargetVtblSetDefaultSlot   = 23; // vt[23] (+0x0B8) void SetPlayerChoiceToDefault(int32_t playerId)
inline constexpr std::size_t kResTargetVtblGetChosenSlot    = congress::kVtblGetChosenSlot; // vt[43] (+0x158) GetChosenTargetIndices
inline constexpr std::size_t kResTargetVtblGetFinalSlot     = 44; // vt[44] (+0x160) GetFinalTarget
inline constexpr std::size_t kEmergencyInstanceSize         = 0x0B0; // sizeof(Emergency::Instance) = 176 B
inline constexpr std::size_t kOffEmergTargetPlayer          = 0x000; // int32_t m_eTargetPlayer (-1 if none)
inline constexpr std::size_t kOffEmergType                  = 0x004; // int32_t m_eEmergencyType (EmergencyAlliance definition index)
inline constexpr std::size_t kOffEmergStartTurn             = 0x008; // int32_t m_iStartTurn
inline constexpr std::size_t kOffEmergEndTurn               = 0x00C; // int32_t m_iEndTurn (-1 if pending)
inline constexpr std::size_t kOffEmergIsComplete            = 0x010; // uint8_t bComplete
inline constexpr std::size_t kOffEmergIsExpired             = 0x011; // uint8_t bExpired (post-completion lockout expired)
inline constexpr std::size_t kOffEmergForceTargetWin        = 0x012; // uint8_t bForceTargetWin inside Emergency::Instance (0x196374)
inline constexpr std::size_t kOffEmergMembersVec            = 0x030; // CivVector<int32_t> m_aMemberPlayerIDs (data@+0x30, cap@+0x38, count@+0x40)
inline constexpr std::size_t kOffEmergGoalTargetsVec        = 0x048; // CivVector<uint32_t> m_Data (city plot indices when m_DataType == 0 [CITY_ID], or player IDs when 1 [PLAYER_TYPES]; data@+0x48, count@+0x58)
inline constexpr std::size_t kOffEmergGoalCompVec           = 0x060; // CivVector<uint8_t> m_Success (data@+0x60, count@+0x70)
inline constexpr std::size_t kOffEmergDataType              = 0x090; // int32_t m_DataType (-1 = NO_DATA, 0 = CITY_ID [stores city plot indices in m_Data], 1 = PLAYER_TYPES)
inline constexpr std::size_t kOffEmergPlayerScoresVec       = 0x098; // CivVector<int32_t> m_aPlayerScores (indexed by playerId: data@+0x98, count@+0xA8)
inline constexpr std::size_t kOffResVotes                   = congress::kResVotes; // int32_t m_aVotes[64] inside Congress::Resolution

// --- City, BuildQueue, Power & District ---
inline constexpr std::size_t kOffCityGreatWorks             = city::kBuildings; // CityGreatWorks subobject inside City::Instance (shared with City::Buildings)
inline constexpr std::size_t kOffCityId                     = city::kId; // int32_t
inline constexpr std::size_t kOffCityX                      = city::kX; // int32_t
inline constexpr std::size_t kOffCityY                      = city::kY; // int32_t
inline constexpr std::size_t kOffCityOwner                  = city::kOwner; // int32_t
inline constexpr std::size_t kOffCityPopulation             = 0x268; // int32_t
inline constexpr std::size_t kOffCityIsCapital              = 0x280; // uint8_t
inline constexpr std::size_t kOffCityGold                   = 0x8B8; // City::Gold (embedded)
inline constexpr std::size_t kOffCityGrowth                 = 0x970; // City::Growth (embedded)
inline constexpr std::size_t kOffCityReligion               = 0xA60; // City::Religion (embedded inside FAutoVariable at +0xA50)
inline constexpr std::size_t kOffCityRelMajority            = 0x008; // int32_t m_eMajorityReligion (-1 if none)
inline constexpr std::size_t kOffCityDistricts              = city::kDistricts; // City::Districts (embedded inside FAutoVariable at +0xB48)
inline constexpr std::size_t kOffCityDistCount              = 0x018; // uint32_t m_aDistrictIDs.size()
inline constexpr std::size_t kOffCityCulture                = 0xB90; // City::Culture (embedded inside FAutoVariable at +0xB80)
inline constexpr std::size_t kOffCityCitizens               = 0xC28; // City::Citizens (embedded inside FAutoVariable at +0xC18)
inline constexpr std::size_t kOffCityBuildings              = city::kBuildings; // City::Buildings (embedded inside FAutoVariable at +0xCA0)
inline constexpr std::size_t kOffCityBuildQueueAuto         = 0x10C0; // FAutoVariable<BuildQueue> -> +0x10 or edit()
inline constexpr std::size_t kOffCityBuildQueue             = city::kBuildQueue; // embedded City::BuildQueue (kOffCityBuildQueueAuto + 0x10)
inline constexpr std::size_t kOffCityCulturalIdentity       = 0x1630; // City::CulturalIdentity (embedded)
inline constexpr std::size_t kOffCityCultLoyaltyFixed       = 0x0A8; // int32_t m_kLoyalty (FixedPoint / 256)
inline constexpr std::size_t kOffCityCultPotentialXferAuto  = 0x170; // FAutoVariable<int32_t> m_ePotentialTransferPlayer inside City::CulturalIdentity (0x1153AE)
inline constexpr std::size_t kOffCityCultPotentialXferPlayer = 0x180; // int32_t m_ePotentialTransferPlayer value inside City::CulturalIdentity (city + 0x17B0; 0x3446D8)
inline constexpr std::size_t kOffCityOrigOwner              = 0x220; // int32_t m_eOwnerBeforeOccupation (for true original founder use kOffCityOrigFounder +0x0F0)
inline constexpr std::size_t kOffCityJustConquered          = 0x2E0; // int32_t m_eJustConqueredFrom (-1 if none)
inline constexpr std::size_t kOffCityPropertiesMap          = 0x1A0; // embedded Data::TypedVariantMap (FAutoVar at +0x190)
inline constexpr std::size_t kOffCityIsOccupied             = 0x328; // uint8_t m_bOccupied
inline constexpr std::size_t kOffCityNamePtr                = 0x8A0; // const char* (String::BasicT inside City::Instance)
inline constexpr std::size_t kOffDistrictId                 = 0x0A0; // int32_t m_iID
inline constexpr std::size_t kOffDistrictX                  = 0x0C0; // int32_t m_iX
inline constexpr std::size_t kOffDistrictY                  = 0x0C4; // int32_t m_iY
inline constexpr std::size_t kOffDistrictCityId             = 0x0D8; // int32_t m_iCityID
inline constexpr std::size_t kOffDistrictType               = district::kType; // int32_t m_eType (0 = DISTRICT_CITY_CENTER)
inline constexpr std::size_t kOffDistrictGarrisonDmg        = 0x318; // int32_t m_iGarrisonDamage
inline constexpr std::size_t kOffDistrictOuterDmg           = 0x330; // int32_t m_iOuterDefensesDamage
inline constexpr std::size_t kOffDistrictRemAttacks         = 0x360; // int32_t m_iRemainingAttacks
inline constexpr std::size_t kOffDistrictIsPillaged         = 0x458; // uint8_t m_bPillaged
inline constexpr std::size_t kOffBuildQueueFrontPtr         = 0x1D0; // BuildQueueEntry* m_pData (check m_iSize > 0 before reading)
inline constexpr std::size_t kOffBuildQueueSize             = 0x1E0; // int32_t m_iSize (0 when empty)
inline constexpr std::size_t kOffCityOrigFounder            = 0x0F0; // int32_t m_eOriginalOwner (original founder; read by Lua::ICity::lGetOriginalOwner)
inline constexpr std::size_t kOffCityIsOrigCapital          = 0x298; // uint8_t m_bIsOriginalCapital
inline constexpr std::size_t kOffCityJustRebelled           = 0x2F8; // int32_t m_eJustRebelled (-1 if none)
inline constexpr std::size_t kOffCityPower                  = city::kPower; // embedded City::Power inside City::Instance (FAutoVariable at +0x1838)
inline constexpr std::size_t kOffCityPowerFree              = 0x008; // int32_t m_xFreePower (unmodified FixedPointT<8>)
inline constexpr std::size_t kOffCityPowerTemp              = 0x030; // int32_t m_xTemporaryPower (FixedPointT<8> / 256.0f)
inline constexpr std::size_t kOffCityPowerReq               = 0x058; // int32_t m_xRequiredPower (FixedPointT<8>)
inline constexpr std::size_t kOffCityPowerFreeMod           = 0x0A8; // int32_t m_iFreePowerModifier (int % bonus)
inline constexpr std::size_t kOffCityGrowthHousCivics       = 0x030; // int32_t HousingFromCivics
inline constexpr std::size_t kOffCityGrowthHousGp           = 0x034; // int32_t HousingFromGreatPeople
inline constexpr std::size_t kOffCityGrowthHousStartEra     = 0x038; // int32_t HousingFromStartingEra
inline constexpr std::size_t kOffCityGrowthHousGw           = 0x03C; // int32_t HousingFromGreatWorks
inline constexpr std::size_t kOffCityGrowthAmenEntBonus     = 0x040; // int32_t AmenitiesFromEntertainmentBonus (additive to GetAmenitiesFromEntertainment)
inline constexpr std::size_t kOffCityGrowthAmenCivics       = 0x044; // int32_t AmenitiesFromCivics
inline constexpr std::size_t kOffCityGrowthAmenGp           = 0x048; // int32_t AmenitiesFromGreatPeople
inline constexpr std::size_t kOffCityGrowthAmenCs           = 0x04C; // int32_t AmenitiesFromCityStates
inline constexpr std::size_t kOffCityGrowthAmenNatParks     = 0x054; // int32_t AmenitiesFromNationalParks
inline constexpr std::size_t kOffCityGrowthAmenStartEra     = 0x058; // int32_t AmenitiesFromStartingEra
inline constexpr std::size_t kOffCityGrowthAmenImpr         = 0x05C; // int32_t AmenitiesFromImprovements
inline constexpr std::size_t kOffCityGrowthAmenGov          = 0x060; // int32_t AmenitiesFromGovernors
inline constexpr std::size_t kOffCityGrowthAmenDists        = 0x064; // int32_t AmenitiesFromDistricts
inline constexpr std::size_t kOffCityGrowthAmenNatWond      = 0x068; // int32_t AmenitiesFromNaturalWonders
inline constexpr std::size_t kOffCityGrowthAmenTraits       = 0x06C; // int32_t AmenitiesFromTraits
inline constexpr std::size_t kOffCityGrowthFoodFixed        = 0x080; // int32_t m_xFood (FixedPointT<8> / 256.0f)
inline constexpr std::size_t kOffBuildQueueOverflowFixed    = 0x1F4; // int32_t m_xProductionOverflow (FixedPointT<8> / 256.0f)
inline constexpr std::size_t kOffCityCultureStoredFixed     = 0x008; // int32_t m_xCulture (FixedPointT<8> / 256.0f)
inline constexpr std::size_t kOffCityCulturePlotsExp        = 0x010; // int32_t m_iNumPlotsExpanded
inline constexpr std::size_t kOffCityCultureNextPlotIdx     = 0x01C; // int32_t m_iNextPlotIndex (-1 if none)
inline constexpr std::size_t kBuildQueueNodeStride          = 0x038; // sizeof(GameCore::City::BuildQueueNode) = 56 B
inline constexpr std::size_t kOffBuildQueueNodeUnit         = 0x010; // int32_t unitType
inline constexpr std::size_t kOffBuildQueueNodeBldg         = 0x014; // int32_t buildingType
inline constexpr std::size_t kOffBuildQueueNodeDist         = 0x018; // int32_t districtType
inline constexpr std::size_t kOffBuildQueueNodeProj         = 0x01C; // int32_t projectType
inline constexpr std::size_t kOffBuildQueueNodeForm         = 0x020; // int32_t militaryFormation
inline constexpr std::size_t kOffBuildQueueNodeLoc          = 0x028; // PlotCoord m_kLocation ({int32_t x, y})
inline constexpr std::size_t kOffBuildQueueNodeType         = 0x030; // int32_t orderType (0=Unit, 1=Building, 2=District, 3=Project)
inline constexpr std::size_t kOffBuildQueueNodeFlags        = 0x034; // uint32_t flags (PARAM_FLAGS)
inline constexpr uint32_t    kBuildQueueNodeFlagRepair      = 0x01u; // bit 0 of kOffBuildQueueNodeFlags => repair order

// --- Unit ---
inline constexpr std::size_t kOffUnitArchComp               = 0x888; // Unit::Archaeology component inside Unit::Instance
inline constexpr std::size_t kOffUnitArchHomeCityId         = 0x8A0; // int32_t m_iHomeCityId inside Unit::Instance
inline constexpr std::size_t kOffUnitArchHomeBldgIdx        = 0x8A4; // int32_t m_iHomeBuildingIdx inside Unit::Instance
inline constexpr std::size_t kOffUnitArtifactIdx            = 0x8AC; // int32_t m_iArtifactIndex inside Unit::Instance
inline constexpr std::size_t kOffUnitArchStateIdx0          = 0x010; // int32_t artifact slot 0 inside Unit::Archaeology state
inline constexpr std::size_t kOffUnitArchStateIdx1          = 0x014; // int32_t artifact slot 1 inside Unit::Archaeology state
inline constexpr std::size_t kOffUnitArchStateChoosing      = 0x019; // uint8_t bIsChoosingArtifact inside Unit::Archaeology state
inline constexpr std::size_t kOffUnitEspAutoVar             = 0x8C8; // FAutoVariable<Unit::Espionage> inside Unit::Instance (value at +0x8D8)
inline constexpr std::size_t kOffUnitEspOperation           = 0x920; // int32_t m_eOperation inside Unit::Instance (0x8D8+0x48; -1 if idle)
inline constexpr std::size_t kOffUnitEspEscaping            = 0x959; // uint8_t m_bIsEscaping inside Unit::Instance (0x8D8+0x81)
inline constexpr std::size_t kOffUnitId                     = unit::kId; // int32_t
inline constexpr std::size_t kOffUnitType                   = unit::kType; // int32_t
inline constexpr std::size_t kOffUnitX                      = 0x0F8; // int32_t
inline constexpr std::size_t kOffUnitY                      = 0x0FC; // int32_t
inline constexpr std::size_t kOffUnitOwner                  = 0x128; // int32_t
inline constexpr std::size_t kOffUnitActivityType           = 0x288; // uint32_t ActivityTypes hash
inline constexpr std::size_t kOffUnitDomain                 = 0x2A0; // int32_t m_eDomain (0=SEA, 1=AIR, 2=LAND, 3=IMMOBILE, 4=HOVER)
inline constexpr int32_t     kDomainSea                     = 0;
inline constexpr int32_t     kDomainAir                     = 1;
inline constexpr int32_t     kDomainLand                    = 2;
inline constexpr int32_t     kDomainImmobile                = 3;
inline constexpr int32_t     kDomainHover                   = 4;
inline constexpr std::size_t kOffUnitMilitaryForm           = unit::kFormation; // int32_t m_eMilitaryFormation (0=Standard, 1=Corps/Fleet, 2=Army/Armada)
inline constexpr std::size_t kOffUnitDamage                 = 0x4C0; // int32_t
inline constexpr std::size_t kOffUnitFortifyTurns           = 0x4D8; // int32_t m_iFortifyTurns
inline constexpr std::size_t kOffUnitMovesFixed             = 0x4F0; // int32_t (FixedPoint / 256)
inline constexpr std::size_t kOffUnitBuildCharges           = 0x538; // int32_t
inline constexpr std::size_t kOffUnitExperience             = 0x970; // Unit::Experience (embedded inside FAutoVariable at +0x960)
inline constexpr std::size_t kOffUnitExpCanPromote          = 0x008; // uint8_t m_bHasPromotionPending
inline constexpr std::size_t kOffUnitExpPromoCount          = 0x048; // int32_t promotion count (GetPromotionListSize)
inline constexpr std::size_t kOffUnitRelStrength            = 0xA00; // int32_t m_iReligiousStrength
inline constexpr std::size_t kOffUnitRelType                = 0xA04; // int32_t m_eReligionType (-1 if non-religious)
inline constexpr std::size_t kOffUnitSpreadCharges          = 0xA08; // int32_t m_iSpreadCharges
inline constexpr std::size_t kOffUnitRelHealCharges         = 0xA0C; // int32_t m_iReligiousHealCharges
inline constexpr std::size_t kOffUnitFormation              = 0xBB8; // Formation::Instance* inside Unit::Instance
inline constexpr std::size_t kOffUnitExpLocked              = 0x00A; // uint8_t m_bExperienceLocked
inline constexpr std::size_t kOffUnitExpPoints              = 0x00C; // int32_t m_iExperience (plain int32_t)
inline constexpr std::size_t kOffUnitExpLevel               = 0x010; // int32_t m_iLevel (plain int32_t, 1-based)
inline constexpr std::size_t kOffUnitExpStoredPromos        = 0x014; // int32_t m_iStoredPromotions
inline constexpr std::size_t kOffUnitExpGenModFixed         = 0x028; // int32_t m_xGeneralExperienceModifier (FixedPointT<8>)
inline constexpr std::size_t kOffUnitExpAtkModFixed         = 0x02C; // int32_t m_xAttackingExperienceModifier (FixedPointT<8>)
inline constexpr std::size_t kOffUnitAttacksRemaining       = 0x508; // int32_t m_iAttacksRemaining
inline constexpr std::size_t kOffUnitActionCharges          = 0x568; // int32_t m_iActionCharges
inline constexpr std::size_t kOffUnitEspionage              = 0x8D8; // embedded Unit::Espionage inside Unit::Instance (FAutoVar at +0x8C8)
inline constexpr std::size_t kOffUnitGreatPerson            = 0x9D0; // embedded Unit::GreatPerson inside Unit::Instance (FAutoVar at +0x9C0)
inline constexpr std::size_t kOffUnitGpIndividual           = 0x008; // int32_t m_eIndividual inside Unit::GreatPerson (-1 if not GP)
inline constexpr std::size_t kOffUnitGpClass                = 0x00C; // int32_t m_eClass inside Unit::GreatPerson (-1 if not GP)
inline constexpr std::size_t kOffUnitGpActionCharges        = 0x010; // int32_t m_iActionCharges inside Unit::GreatPerson
inline constexpr std::size_t kOffUnitEspOp                  = 0x048; // int32_t m_eOperation inside Unit::Espionage (-1 if none)
inline constexpr std::size_t kOffUnitEspOpEndTurn           = 0x04C; // int32_t m_iOperationEndTurn inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspEscapeRoute         = 0x070; // int32_t m_eEscapeRoute inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspStolenBoost         = 0x074; // int32_t m_eStolenBoost inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspSiphonedGold        = 0x078; // int32_t m_iSiphonedGold inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspStolenGwIdx         = 0x07C; // int32_t m_iStolenGreatWorkIndex inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspCounterCity         = 0x080; // uint8_t m_bCounterSpyEntireCity inside Unit::Espionage
inline constexpr std::size_t kOffUnitEspIsEscaping          = 0x081; // uint8_t m_bEscaping inside Unit::Espionage
inline constexpr std::size_t kOffUnitDefPtr                 = 0x098; // const Definition::Unit* inside Unit::Instance
inline constexpr std::size_t kOffUnitOriginalOwner          = 0x140; // int32_t m_eOriginalOwner (PlayerTypes)
inline constexpr std::size_t kOffUnitPropertiesMap          = 0x1F0; // embedded Data::TypedVariantMap inside Unit::Instance
inline constexpr std::size_t kOffUnitIsEmbarked             = 0x2B8; // uint8_t m_bEmbarked
inline constexpr std::size_t kOffUnitIsDelayedDeath         = 0x2E8; // uint8_t m_bDelayedDeath
inline constexpr std::size_t kOffUnitOperationTimer         = 0x520; // int32_t m_iOperationTimer (>0 => IsBusy)
inline constexpr std::size_t kOffUnitParkCharges            = 0x550; // int32_t m_iParkCharges
inline constexpr std::size_t kOffUnitAirSlotMod             = 0x580; // int32_t m_iAirSlotModifier
inline constexpr std::size_t kOffUnitDisasterCharges        = 0x5C8; // int32_t m_iDisasterCharges
inline constexpr std::size_t kOffUnitAttackAfterMove        = 0x628; // uint8_t m_bCanAttackAfterMove
inline constexpr std::size_t kOffUnitHasHiddenVis           = 0x700; // uint8_t m_bHasHiddenVisibility
inline constexpr std::size_t kOffUnitHiddenVisForfeit       = 0x718; // uint8_t m_bHiddenVisibilityForfeit
inline constexpr std::size_t kOffUnitExtraMoves             = 0x838; // int32_t m_iExtraMoves
inline constexpr std::size_t kOffUnitAttackRange            = 0x880; // int32_t m_iAttackRange
inline constexpr std::size_t kOffUnitReligionAutoVar        = 0x9E8; // FAutoVariable<Unit::Religion> (embedded value at +0x9F8)
inline constexpr std::size_t kOffUnitPendingOpsCount        = 0xCE8; // int32_t pending operations count (!= 0 => HasPendingOperations)
inline constexpr std::size_t kOffUnitHeroClassType          = 0xD08; // int32_t m_eHeroClassType (-1 if not Hero)

// --- AI Controllers ---
inline constexpr std::size_t kOffAiEspPlayer                = 0x098; // Player::Instance* inside AI::Espionage
inline constexpr std::size_t kOffAiDiploPlayer              = 0x098; // Player::Instance* inside AI::Diplomatic
inline constexpr std::size_t kOffAiTacticalPlayer           = 0x098; // Player::Instance* inside AI::Tactical
inline constexpr std::size_t kOffAiResearchPlayer           = 0x098; // Player::Instance* inside AI::Research
inline constexpr std::size_t kOffAiGovPlayer                = 0x098; // Player::Instance* inside AI::Governors
inline constexpr std::size_t kOffAiReligiousPlayer          = 0x098; // Player::Instance* inside AI::Religious
inline constexpr std::size_t kOffAiEconomicPlayer           = 0x098; // Player::Instance* inside AI::Economic
inline constexpr std::size_t kOffAiCtrlPlayer               = 0x090; // Player::Instance* inside AI::Control::Manager
inline constexpr std::size_t kOffAiCityBuildCity            = 0x090; // City::Instance* inside AI::CityBuild
inline constexpr std::size_t kOffAiCulturePlayer            = 0x090; // Player::Instance* inside AI::CultureAi
inline constexpr std::size_t kOffAiGrandStratPlayer         = 0x090; // Player::Instance* inside AI::GrandStrategic
inline constexpr std::size_t kOffAiMilitaryPlayer           = 0x090; // Player::Instance* inside AI::Military
inline constexpr std::size_t kOffAiCtrlPriority             = 0x108; // int32_t (-1 = done turn, 4 = activate)

// --- Definition Field Offsets & Flags ---
inline constexpr std::size_t kOffBeliefDefClassHash         = 0x018; // uint32_t m_hBeliefClassHash inside Definition::Belief
inline constexpr std::size_t kOffDistDefTravelTime          = 0x04C; // int32_t TravelTime inside Definition::District (>0 indicates escape route)
inline constexpr std::size_t kOffBldgDefPurchaseYield       = 0x020; // uint32_t MakeHash(PurchaseYield), 0 if not purchasable
inline constexpr std::size_t kOffBldgDefFlags2              = 0x159; // bit 4 (0x10) => RequiresPlacement (Wonders)
inline constexpr uint8_t     kBldgDefFlag2RequiresPlacement = 0x10;  // bit 4 of kOffBldgDefFlags2 (+0x159)
inline constexpr std::size_t kOffUnitDefPurchaseYield       = 0x02C; // uint32_t MakeHash(PurchaseYield), 0 if not purchasable
inline constexpr std::size_t kOffUnitDefFlags2              = 0x1B9; // uint8_t bit 7 (0x80): MustPurchase flag
inline constexpr uint8_t     kUnitDefFlag2MustPurchase      = 0x80;  // bit 7 of kOffUnitDefFlags2 (+0x1B9)
inline constexpr std::size_t kOffGwDefObjTypePtr            = 0x0B8; // const Definition::GreatWorkObject* inside Definition::GreatWork
inline constexpr std::size_t kOffGwObjDefType               = 0x014; // int32_t eObjectType inside Definition::GreatWorkObject
inline constexpr std::size_t kOffRouteDefHash               = 0x018; // uint32_t m_Hash inside Definition::Route
inline constexpr std::size_t kOffRouteXp2DefBuildCharges    = 0x01C; // int32_t BuildCharges inside Definition::Route_XP2

// --- Verified Engine Enums ---
enum class DealProposalAction : int32_t {
    None              = 0,
    Accepted          = 1,
    Rejected          = 2,
    Adjusted          = 3,
    Proposed          = 4,
    Demanded          = 5,
    Equalize          = 6,
    Inspect           = 7,
    Closed            = 8,
    Pending           = 9,
    EqualizeFailed    = 10,
    Gifted            = 11,
    RejectedPermanent = 12,
};

enum class DealValidationResult : int32_t {
    Invalid           = 0,
    Valid             = 1,
    MissingDependency = 2,
};

enum class DealDirection : int32_t {
    Outgoing = 0,
    Incoming = 1,
};

enum class DealCitySubType : int32_t {
    None  = 0,  // default/unset (also treated as transfer/return by GetCity/Enact)
    Cede  = 1,  // CEDE_OCCUPIED
    Offer = 2,  // city transfer/return created by CreatePossible
};

enum class BuildQueueOrderType : int32_t {
    Unit     = 0,
    Building = 1,
    District = 2,
    Project  = 3,
};

enum class BuildQueueInsertMode : int32_t {
    UseRequest = 0,
    Exclusive  = 1,
    Prepend    = 2,
    Append     = 3,
    Default    = 3,  // legacy alias for Append
    InsertAt   = 4,
    PopFront   = 5,
    PopBack    = 6,
    RemoveAt   = 7,
    Clear      = 8,
    Swap       = 9,
    MoveTo     = 10,
    ReplaceAt  = 11,
};

enum class PlayerOpReqMode : int32_t {
    Exclusive = 0,
    Prepend   = 1,
    Append    = 2,
};

enum class AiCtrlPriority : int32_t {
    Done     = -1,
    Activate = 4,
};

enum class CityDestroyDirective : int32_t {
    LiberateFounder       = 0,
    LiberatePreviousOwner = 1,
    Keep                  = 2,
    Raze                  = 3,
    Refuse                = 4,
};

enum class CityTransferType : uint32_t {
    ByCombat           = MakeHash("BY_COMBAT"),            // 0xBA0D34DEu
    ByCulturalIdentity = MakeHash("BY_CULTURAL_IDENTITY"), // 0xD3FB88ACu
    ByGift             = MakeHash("BY_GIFT"),              // 0x9368EE51u
    ByLiberation       = MakeHash("BY_LIBERATION"),        // 0x1586D03Cu
    BySettler          = MakeHash("BY_SETTLER"),           // 0x61723064u
    None               = 0xFFFFFFFFu,
};

enum class DiplomaticVisibilityType : int32_t {
    None      = 0,
    Limited   = 1,
    Full      = 2,
    Secret    = 3,
    TopSecret = 4,
};

enum class ResolutionTargetType : int32_t {
    Player             = 0,   // 0x9F6A00 ("PlayerType")
    Religion           = 1,   // 0x9F6B78 ("ReligionType")
    Resource           = 2,   // 0x9F6CF0 ("ResourceType")
    UnitPromotion      = 3,   // 0x9F6E68 (ResolutionUnitPromotionTarget, "UnitPromotionClass")
    UnitPromotionClass = 3,   // alias matching slot[0] "UnitPromotionClass"
    District           = 4,   // 0x9F6FE0 ("DistrictType")
    Policy             = 5,   // 0x9F7158 ("PolicyType")
    Government         = 6,   // 0x9F72D0 ("GovernmentType")
    Project            = 7,   // 0x9F7448 ("ProjectType")
    GreatWorkObject    = 8,   // 0x9F75C0 ("GreatWorkObjectType")
    GreatPersonClass   = 9,   // 0x9F7738 ("GreatPersonClassType")
    MinorCivBonus      = 10,  // 0x9F78B0 ("MinorCivBonusType")
    Governor           = 11,  // 0x9F7A28 ("GovernorType")
    Yield              = 12,  // 0x9F7BA0 ("YieldType")
    Building           = 13,  // 0x9F7D18 ("BuildingType")
    Feature            = 14,  // 0x9F7E90 ("FeatureType")
    UnitOperation      = 15,  // 0x9F8008 ("OperationType", ResolutionUnitOperationTarget)
};

enum class EspionageResultType : int32_t {
    None              = -1,
    Killed            = 0,
    Captured          = 1,
    FailEscape        = 2,
    FailUndetected    = 3,
    SuccessDetected   = 4,
    SuccessUndetected = 5,
};

enum class ArtifactType : int32_t {
    None          = 0,
    GoodyHut      = 1,
    BarbarianCamp = 2,
    BattleFought  = 3,
    ShipSunk      = 4,
    HeroicRelic   = 5,
};

enum class ResourceAmountSource : int32_t {
    Owned    = 0,
    Imported = 1,
    Exported = 2,
};

enum class QuestState : int32_t {
    None      = 0,
    Active    = 1,
    Completed = 2,
    Cancelled = 3,
};
inline constexpr int32_t kQuestStateActive = static_cast<int32_t>(QuestState::Active);

enum class YieldType : int32_t {
    Food       = 0,
    Production = 1,
    Gold       = 2,
    Science    = 3,
    Culture    = 4,
    Faith      = 5,
};

enum class MilitaryFormationType : int32_t {
    Standard     = 0,
    CorpsOrFleet = 1,
    ArmyOrArmada = 2,
};

enum class RequirementResult : int32_t {
    Met       = 0,
    NotMet    = 1,
    AlwaysMet = 2,
    NeverMet  = 3,
    MetOnce   = 4,
};

// --- Precomputed Identifier Hashes (MakeHash) ---
inline constexpr uint32_t    kHashPlayerOpMoveGreatWork     = MakeHash("MOVE_GREAT_WORK");          // 0x291D387Eu
inline constexpr uint32_t    kHashParamPlayerOne            = MakeHash("PARAM_PLAYER_ONE");         // 0x0483191Cu
inline constexpr uint32_t    kHashParamCitySrc              = MakeHash("PARAM_CITY_SRC");           // 0x262CB79Eu
inline constexpr uint32_t    kHashParamCityDest             = MakeHash("PARAM_CITY_DEST");          // 0xE5F2CF9Bu
inline constexpr uint32_t    kHashParamBuildingSrc          = MakeHash("PARAM_BUILDING_SRC");       // 0x84DBAD68u
inline constexpr uint32_t    kHashParamBuildingDest         = MakeHash("PARAM_BUILDING_DEST");      // 0xB18E6FA8u
inline constexpr uint32_t    kHashParamGreatWorkIndex       = MakeHash("PARAM_GREAT_WORK_INDEX");   // 0xDC6E26B0u
inline constexpr uint32_t    kHashParamSlot                 = MakeHash("PARAM_SLOT");               // 0x2BADDF94u
inline constexpr uint32_t    kHashParamWmdType              = MakeHash("PARAM_WMD_TYPE");           // 0xA7C79E07u
inline constexpr uint32_t    kHashParamWmd0Type             = MakeHash("PARAM_WMD0_TYPE");          // 0xDC096EFAu
inline constexpr uint32_t    kHashParamPlotPurchase         = MakeHash("PARAM_PLOT_PURCHASE");      // 0xD17440AEu
inline constexpr uint32_t    kHashParamFlags                = MakeHash("PARAM_FLAGS");              // 0xC65A8EA6u
inline constexpr uint32_t    kHashParamModifiers            = MakeHash("PARAM_MODIFIERS");          // 0x97B20A17u
inline constexpr uint32_t    kHashParamMilitaryFormation    = MakeHash("PARAM_MILITARY_FORMATION_TYPE"); // 0x7EC3EADFu
inline constexpr uint32_t    kHashParamDirective            = MakeHash("PARAM_DIRECTIVE");          // 0x7D835547u
inline constexpr uint32_t    kHashParamPromotionType        = MakeHash("PARAM_PROMOTION_TYPE");     // 0xC8B78A39u
inline constexpr uint32_t    kHashGwObjArtifact             = MakeHash("GREATWORKOBJECT_ARTIFACT"); // 0xC90F3F41u
inline constexpr uint32_t    kHashGwObjHero                 = MakeHash("GREATWORKOBJECT_HERO");     // 0x579BEF89u
inline constexpr uint32_t    kHashGwObjSculpture            = MakeHash("GREATWORKOBJECT_SCULPTURE"); // 0x05AFB7A8u
inline constexpr uint32_t    kHashGwObjPortrait             = MakeHash("GREATWORKOBJECT_PORTRAIT"); // 0x14AA6B96u
inline constexpr uint32_t    kHashGwObjLandscape            = MakeHash("GREATWORKOBJECT_LANDSCAPE"); // 0x1E0E0BF4u
inline constexpr uint32_t    kHashGwObjReligious            = MakeHash("GREATWORKOBJECT_RELIGIOUS"); // 0xACA72322u
inline constexpr uint32_t    kHashGwObjWriting              = MakeHash("GREATWORKOBJECT_WRITING");  // 0xB6BB2D49u
inline constexpr uint32_t    kHashGwObjMusic                = MakeHash("GREATWORKOBJECT_MUSIC");    // 0xB487A51Fu
inline constexpr uint32_t    kHashGwObjRelic                = MakeHash("GREATWORKOBJECT_RELIC");    // 0x1154169Eu
inline constexpr uint32_t    kHashResClassBonus             = MakeHash("RESOURCECLASS_BONUS");      // 0xA3FCD07Bu
inline constexpr uint32_t    kHashResClassLuxury            = MakeHash("RESOURCECLASS_LUXURY");     // 0xA9F06A65u
inline constexpr uint32_t    kHashResClassStrategic         = MakeHash("RESOURCECLASS_STRATEGIC");  // 0xC163880Au
inline constexpr uint32_t    kHashResClassArtifact          = MakeHash("RESOURCECLASS_ARTIFACT");   // 0x438194D8u
inline constexpr uint32_t    kHashParamInsertMode           = MakeHash("PARAM_INSERT_MODE");        // 0xAC2FDC09u
inline constexpr uint32_t    kHashValExclusive              = MakeHash("VALUE_EXCLUSIVE");          // 0x97FEA5C6u
inline constexpr uint32_t    kHashValPrepend                = MakeHash("VALUE_PREPEND");            // 0x39D9FBB1u
inline constexpr uint32_t    kHashValAppend                 = MakeHash("VALUE_APPEND");             // 0x1609071Au
inline constexpr uint32_t    kHashValInsertAt               = MakeHash("VALUE_INSERT_AT");          // 0xD3A03C77u
inline constexpr uint32_t    kHashValPopFront               = MakeHash("VALUE_POP_FRONT");          // 0xA7792282u
inline constexpr uint32_t    kHashValPopBack                = MakeHash("VALUE_POP_BACK");           // 0x53D9D24Du
inline constexpr uint32_t    kHashValRemoveAt               = MakeHash("VALUE_REMOVE_AT");          // 0x2B00AE42u
inline constexpr uint32_t    kHashValReplaceAt              = MakeHash("VALUE_REPLACE_AT");         // 0xAD93938Eu
inline constexpr uint32_t    kHashValSwap                   = MakeHash("VALUE_SWAP");               // 0xB9DD137Cu
inline constexpr uint32_t    kHashValMoveTo                 = MakeHash("VALUE_MOVE_TO");            // 0xF65158F0u
inline constexpr uint32_t    kHashValClear                  = MakeHash("VALUE_CLEAR");              // 0x6F471C0Cu

// Deal Item & Agreement Hashes (string-verified via MakeHash)
inline constexpr uint32_t    kHashDealItemGold              = MakeHash("DEAL_ITEM_GOLD");               // 0x05EB0DF7u
inline constexpr uint32_t    kHashDealItemResources         = MakeHash("DEAL_ITEM_RESOURCES");          // 0xC03F9783u
inline constexpr uint32_t    kHashDealItemCities            = MakeHash("DEAL_ITEM_CITIES");             // 0xD384EEB7u
inline constexpr uint32_t    kHashDealItemUnits             = MakeHash("DEAL_ITEM_UNITS");              // 0x3F2BFFC1u
inline constexpr uint32_t    kHashDealItemAgreements        = MakeHash("DEAL_ITEM_AGREEMENTS");         // 0x8BBF84CCu
inline constexpr uint32_t    kHashDealItemTech              = MakeHash("DEAL_ITEM_TECHNOLOGY");         // 0x58FF9801u
inline constexpr uint32_t    kHashDealItemCaptive           = MakeHash("DEAL_ITEM_CAPTIVE");            // 0x9CADB110u
inline constexpr uint32_t    kHashDealItemGreatWork         = MakeHash("DEAL_ITEM_GREATWORK");          // 0x7B595C2Du
inline constexpr uint32_t    kHashDealItemFavor             = MakeHash("DEAL_ITEM_FAVOR");              // 0x89431D84u
inline constexpr uint32_t    kHashDealAgreeOpenBorders      = MakeHash("DIPLOACTION_OPEN_BORDERS");     // 0xF18DFD9Au
inline constexpr uint32_t    kHashDealAgreeAlliance         = MakeHash("DIPLOACTION_ALLIANCE");         // 0x6932036Bu
inline constexpr uint32_t    kHashDealAgreePeace            = MakeHash("DIPLOACTION_MAKE_PEACE");       // 0x209AFA81u
inline constexpr uint32_t    kHashDealAgreeJointWar         = MakeHash("DIPLOACTION_JOINT_WAR");        // 0x236DDA8Au
inline constexpr uint32_t    kHashDealAgreeThirdWar         = MakeHash("DIPLOACTION_THIRD_PARTY_WAR");  // 0xB4F62DA2u
inline constexpr uint32_t    kHashDealAgreeResearch         = MakeHash("DIPLOACTION_RESEARCH_AGREEMENT"); // 0x607FB415u
inline constexpr uint32_t    kHashParamWarType              = MakeHash("WarType");                      // 0xC9F3BFE3u
inline constexpr uint32_t    kHashAllianceResearch          = MakeHash("ALLIANCE_RESEARCH");            // 0xD22C5D65u
inline constexpr uint32_t    kHashAllianceCultural          = MakeHash("ALLIANCE_CULTURAL");            // 0x40C39831u
inline constexpr uint32_t    kHashAllianceEconomic          = MakeHash("ALLIANCE_ECONOMIC");            // 0x5EDE01E0u
inline constexpr uint32_t    kHashAllianceMilitary          = MakeHash("ALLIANCE_MILITARY");            // 0xC7A9F0BFu
inline constexpr uint32_t    kHashAllianceReligious         = MakeHash("ALLIANCE_RELIGIOUS");           // 0xD71225DEu

// Operation Results, Commands & Defense Types
inline constexpr uint32_t    kHashResKeyPlots               = MakeHash("RESULT_PLOTS");                 // 0x7341AB55u
inline constexpr uint32_t    kHashCmdManageCitizen          = MakeHash("MANAGE");                       // 0x2B759233u
inline constexpr uint32_t    kHashDefenseGarrison           = MakeHash("DISTRICT_DEFENSE_GARRISON");    // 0x5E97D629u
inline constexpr uint32_t    kHashDefenseOuter              = MakeHash("DISTRICT_DEFENSE_OUTER");       // 0x6DA56A3Du

// Diplomacy Actions, Statements, Warnings, Promises & WarTypes
inline constexpr uint32_t    kHashActMakeDeal               = MakeHash("MAKE_DEAL");                    // 0x84E9DC8Au
inline constexpr uint32_t    kHashActDenounce               = MakeHash("DENOUNCE");                     // 0x95FDE458u
inline constexpr uint32_t    kHashActSetWarState            = MakeHash("SET_WAR_STATE");                // 0x44001A67u
inline constexpr uint32_t    kHashActSetDelegation          = MakeHash("SET_DELEGATION");               // 0xC08D3473u
inline constexpr uint32_t    kHashActSetEmbassy             = MakeHash("SET_EMBASSY");                  // 0xE7BAC8F1u
inline constexpr uint32_t    kHashActDeclareFriend          = MakeHash("DECLARE_FRIEND");               // 0xC0B4A8BFu
inline constexpr uint32_t    kHashActAlly                   = MakeHash("ALLY");                         // 0xCAE88246u
inline constexpr uint32_t    kHashActRenewAlliance          = MakeHash("RENEW_ALLIANCE");               // 0x0F46727Fu
inline constexpr uint32_t    kHashActSetOpenBorders         = MakeHash("SET_OPEN_BORDERS");             // 0xB4F9542Du
inline constexpr uint32_t    kHashActMakePromise            = MakeHash("MAKE_PROMISE");                 // 0x7A5C1020u
inline constexpr uint32_t    kHashStmtWarnTroops            = MakeHash("WARNING_TOO_MANY_TROOPS_NEAR_ME"); // 0xFD477C47u
inline constexpr uint32_t    kHashStmtWarnSettle            = MakeHash("WARNING_DONT_SETTLE_NEAR_ME");  // 0xBDC2FDABu
inline constexpr uint32_t    kHashStmtWarnConvert           = MakeHash("WARNING_STOP_CONVERTING_MY_CITIES"); // 0x7E1DC89Cu
inline constexpr uint32_t    kHashStmtWarnSpy               = MakeHash("WARNING_STOP_SPYING_ON_ME");    // 0x20592D83u
inline constexpr uint32_t    kHashStmtWarnArtifacts         = MakeHash("WARNING_STOP_DIGGING_UP_ARTIFACTS"); // 0x9BA93CC2u
inline constexpr uint32_t    kHashPromiseBorderTroops       = MakeHash("PLEDGE_KEEP_TROOPS_AWAY_FROM_ME"); // 0x9C55A0D8u (C++ pledge hash)
inline constexpr uint32_t    kHashPromiseKeepTroopsAway     = MakeHash("PROMISE_KEEP_TROOPS_AWAY_FROM_ME"); // 0x46209C01u (Lua PromiseTypes hash)
inline constexpr uint32_t    kHashPromiseDontSettle         = MakeHash("PROMISE_DONT_SETTLE_NEAR_ME");  // 0xFADF5055u
inline constexpr uint32_t    kHashPromiseDontConvert        = MakeHash("PROMISE_DONT_CONVERT_MY_CITIES"); // 0xEF5EA8C1u
inline constexpr uint32_t    kHashPromiseDontSpy            = MakeHash("PROMISE_DONT_SPY_ON_ME");       // 0xC298A89Cu
inline constexpr uint32_t    kHashPromiseDontDigArtifacts   = MakeHash("PROMISE_DONT_DIG_UP_MY_ARTIFACTS"); // 0x1347B09Fu
inline constexpr uint32_t    kHashDiploDeclareFriendship    = MakeHash("DIPLOACTION_DECLARE_FRIENDSHIP"); // 0xE6955567u
inline constexpr uint32_t    kHashDiploRenewAlliance        = MakeHash("DIPLOACTION_RENEW_ALLIANCE");   // 0xAC51799Cu
inline constexpr uint32_t    kHashDiploSurpriseWar          = MakeHash("DIPLOACTION_DECLARE_SURPRISE_WAR"); // 0x1B4D9D8Fu
inline constexpr uint32_t    kHashDiploFormalWar            = MakeHash("DIPLOACTION_DECLARE_FORMAL_WAR"); // 0x1379DA9Eu
inline constexpr uint32_t    kHashDiploHolyWar              = MakeHash("DIPLOACTION_DECLARE_HOLY_WAR"); // 0x254DE4EAu
inline constexpr uint32_t    kHashDiploLiberationWar        = MakeHash("DIPLOACTION_DECLARE_LIBERATION_WAR"); // 0x3D16F838u
inline constexpr uint32_t    kHashDiploReconquestWar        = MakeHash("DIPLOACTION_DECLARE_RECONQUEST_WAR"); // 0xB79338FAu
inline constexpr uint32_t    kHashDiploProtectorateWar      = MakeHash("DIPLOACTION_DECLARE_PROTECTORATE_WAR"); // 0x49EC28F1u
inline constexpr uint32_t    kHashDiploColonialWar          = MakeHash("DIPLOACTION_DECLARE_COLONIAL_WAR"); // 0x79083542u
inline constexpr uint32_t    kHashDiploTerritorialWar       = MakeHash("DIPLOACTION_DECLARE_TERRITORIAL_WAR"); // 0x8AE1DA02u
inline constexpr uint32_t    kHashDiploGoldenAgeWar         = MakeHash("DIPLOACTION_DECLARE_GOLDEN_AGE_WAR"); // 0x15B9A4DBu
inline constexpr uint32_t    kHashDiploRetributionWar       = MakeHash("DIPLOACTION_DECLARE_WAR_OF_RETRIBUTION"); // 0x01D50F1Cu
inline constexpr uint32_t    kHashDiploIdeologicalWar       = MakeHash("DIPLOACTION_DECLARE_IDEOLOGICAL_WAR"); // 0x64219CD1u
inline constexpr uint32_t    kHashDiploMinorCivWar          = MakeHash("DIPLOACTION_DECLARE_WAR_MINOR_CIV"); // 0x82C56017u
inline constexpr uint32_t    kHashDiploDenounce             = MakeHash("DIPLOACTION_DENOUNCE");         // 0xA9B9DCBFu
inline constexpr uint32_t    kHashDiploProposeTrade         = MakeHash("DIPLOACTION_PROPOSE_TRADE");    // 0x00EB1858u
inline constexpr uint32_t    kHashDiploProposePeaceDeal     = MakeHash("DIPLOACTION_PROPOSE_PEACE_DEAL"); // 0x72F8DED3u
inline constexpr uint32_t    kHashDiploDemandTribute        = MakeHash("DIPLOACTION_DEMAND_TRIBUTE");   // 0x03D12C08u
inline constexpr uint32_t    kHashDiploViewTrade            = MakeHash("DIPLOACTION_VIEW_TRADE");       // 0xD6C8E272u
inline constexpr uint32_t    kHashDiploViewDemandTribute    = MakeHash("DIPLOACTION_VIEW_DEMAND_TRIBUTE"); // 0x4802DDE8u
inline constexpr uint32_t    kHashDiploDelegation           = MakeHash("DIPLOACTION_DIPLOMATIC_DELEGATION"); // 0x1EC6B6B0u
inline constexpr uint32_t    kHashDiploEmbassy              = MakeHash("DIPLOACTION_RESIDENT_EMBASSY"); // 0xD836CCFCu
inline constexpr uint32_t    kHashDiploRequestAssistance    = MakeHash("DIPLOACTION_REQUEST_ASSISTANCE"); // 0xAF21F087u
inline constexpr uint32_t    kHashDiploMilitaryRequest      = MakeHash("DIPLOACTION_MILITARY_REQUEST"); // 0x653F02A1u
inline constexpr uint32_t    kHashDiploGrantInfluenceToken  = MakeHash("DIPLOACTION_GRANT_INFLUENCE_TOKEN"); // 0xF442E9C4u
inline constexpr uint32_t    kHashDiploGiftUnit             = MakeHash("DIPLOACTION_GIFT_UNIT");        // 0x6A6803F9u
inline constexpr uint32_t    kHashDiploLiberateCity         = MakeHash("DIPLOACTION_LIBERATE_CITY");    // 0x969F729Au
inline constexpr uint32_t    kHashDiploUseNuclearWeapon     = MakeHash("DIPLOACTION_USE_NUCLEAR_WEAPON"); // 0xA38D1E2Du
inline constexpr uint32_t    kHashDiploAllianceResearch     = MakeHash("DIPLOACTION_ALLIANCE_RESEARCH"); // 0x19AF6F33u
inline constexpr uint32_t    kHashDiploAllianceMilitary     = MakeHash("DIPLOACTION_ALLIANCE_MILITARY"); // 0x0C2AC2E9u
inline constexpr uint32_t    kHashDiploAllianceEconomic     = MakeHash("DIPLOACTION_ALLIANCE_ECONOMIC"); // 0x955D33B6u
inline constexpr uint32_t    kHashDiploAllianceCultural     = MakeHash("DIPLOACTION_ALLIANCE_CULTURAL"); // 0x8B40AA67u
inline constexpr uint32_t    kHashDiploAllianceReligious    = MakeHash("DIPLOACTION_ALLIANCE_RELIGIOUS"); // 0x55D1522Du
inline constexpr uint32_t    kHashDiploKeepPromiseSettle    = MakeHash("DIPLOACTION_KEEP_PROMISE_DONT_SETTLE_TOO_NEAR"); // 0x7A8B5428u
inline constexpr uint32_t    kHashDiploKeepPromiseConvert   = MakeHash("DIPLOACTION_KEEP_PROMISE_DONT_CONVERT"); // 0xE05BB2E3u
inline constexpr uint32_t    kHashDiploKeepPromiseSpy       = MakeHash("DIPLOACTION_KEEP_PROMISE_DONT_SPY"); // 0x9CC51404u
inline constexpr uint32_t    kHashDiploKeepPromiseArtifacts = MakeHash("DIPLOACTION_KEEP_PROMISE_DONT_DIG_ARTIFACTS"); // 0x85E6EF32u
inline constexpr uint32_t    kHashWarSurprise               = MakeHash("SURPRISE_WAR");                 // 0x4396D725u
inline constexpr uint32_t    kHashWarFormal                 = MakeHash("FORMAL_WAR");                   // 0x73B8C966u
inline constexpr uint32_t    kHashWarHoly                   = MakeHash("HOLY_WAR");                     // 0x09E5F2AEu
inline constexpr uint32_t    kHashWarReconquest             = MakeHash("RECONQUEST_WAR");               // 0x75729CCCu
inline constexpr uint32_t    kHashWarLiberation             = MakeHash("LIBERATION_WAR");               // 0xFFF75C0Eu
inline constexpr uint32_t    kHashWarDefensivePact          = MakeHash("DEFENSIVE_PACT");               // 0xFB189687u
inline constexpr uint32_t    kHashWarJoint                  = MakeHash("JOINT_WAR");                    // 0x1D3FE969u
inline constexpr uint32_t    kHashWarSuzerain               = MakeHash("SUZERAIN_WAR");                 // 0x5064CE64u
inline constexpr uint32_t    kHashWarProtectorate           = MakeHash("PROTECTORATE_WAR");             // 0x114B1C94u
inline constexpr uint32_t    kHashWarColonial               = MakeHash("COLONIAL_WAR");                 // 0x21D37FE8u
inline constexpr uint32_t    kHashWarTerritorial            = MakeHash("TERRITORIAL_WAR");              // 0x4599AE3Fu
inline constexpr uint32_t    kHashWarGoldenAge              = MakeHash("GOLDEN_AGE_WAR");               // 0xD75800EDu
inline constexpr uint32_t    kHashWarEmergency              = MakeHash("EMERGENCY_WAR");                // 0x01F4DE45u
inline constexpr uint32_t    kHashWarRetribution            = MakeHash("WAR_OF_RETRIBUTION");           // 0x38EB3CECu
inline constexpr uint32_t    kHashWarIdeological            = MakeHash("IDEOLOGICAL_WAR");              // 0xAB59E8ECu

// Common Player / City / Unit Operations, Commands, Parameters, Activities & Yields
inline constexpr uint32_t    kHashPlayerOpChooseTech        = MakeHash("RESEARCH");                     // 0x6E273371u
inline constexpr uint32_t    kHashPlayerOpChooseCivic       = MakeHash("PROGRESS_CIVIC");               // 0x9FA5C528u
inline constexpr uint32_t    kHashPlayerOpDiploDeclareWar   = MakeHash("DECLARE_WAR");              // 0xB6E469AFu (Lua PlayerOperations.DIPLOMACY_DECLARE_WAR)
inline constexpr uint32_t    kHashPlayerOpDiploMakePeace    = MakeHash("MAKE_PEACE");               // 0x19A71B70u (Lua PlayerOperations.DIPLOMACY_MAKE_PEACE)
inline constexpr uint32_t    kHashPlayerOpFoundPantheon     = MakeHash("FOUND_PANTHEON");               // 0x9671C7D1u
inline constexpr uint32_t    kHashPlayerOpFoundReligion     = MakeHash("FOUND_RELIGION");               // 0xA4DAFFB5u
inline constexpr uint32_t    kHashPlayerOpAddBelief         = MakeHash("ADD_BELIEF");                   // 0xF8828E24u
inline constexpr uint32_t    kHashPlayerOpGiveInfluenceToken = MakeHash("GIVE_INFLUENCE_TOKEN");        // 0x99EC0BCEu
inline constexpr uint32_t    kHashPlayerOpRecruitGp         = MakeHash("RECRUIT_GREAT_PERSON");         // 0xE8E854BAu
inline constexpr uint32_t    kHashPlayerOpRejectGp          = MakeHash("REJECT_GREAT_PERSON");          // 0x05ACE248u
inline constexpr uint32_t    kHashPlayerOpPatronizeGp       = MakeHash("PATRONIZE_GREAT_PERSON");       // 0xEBDEB9F6u
inline constexpr uint32_t    kHashPlayerOpUnlockPolicies    = MakeHash("UNLOCK_POLICIES");              // 0xBD51F5F4u
inline constexpr uint32_t    kHashPlayerOpLevyMilitary      = MakeHash("LEVY_MILITARY");                // 0xE6E2DBB2u
inline constexpr uint32_t    kHashPlayerOpReturnLeviedMil   = MakeHash("RETURN_LEVIED_MILITARY");       // 0x61AEE7DDu
inline constexpr uint32_t    kHashPlayerOpSetEscapeRoute    = MakeHash("SET_ESCAPE_ROUTE");             // 0x63737DC4u
inline constexpr uint32_t    kHashPlayerOpChooseArtifact    = MakeHash("CHOOSE_ARTIFACT_PLAYER");       // 0x07247E03u
inline constexpr uint32_t    kHashPlayerOpAppointGovernor   = MakeHash("APPOINT_GOVERNOR");             // 0xA68659ABu
inline constexpr uint32_t    kHashPlayerOpAssignGovernor    = MakeHash("ASSIGN_GOVERNOR");              // 0xF97C278Bu
inline constexpr uint32_t    kHashPlayerOpPromoteGovernor   = MakeHash("PROMOTE_GOVERNOR");             // 0x7D3DA99Du
inline constexpr uint32_t    kHashPlayerOpCommemorate       = MakeHash("COMMEMORATE");                  // 0x9E4DDFD9u
inline constexpr uint32_t    kHashPlayerOpAcceptEmergency   = MakeHash("ACCEPT_EMERGENCY");             // 0xEDBB0064u
inline constexpr uint32_t    kHashPlayerOpRejectEmergency   = MakeHash("REJECT_EMERGENCY");             // 0xD57E9EB6u
inline constexpr uint32_t    kHashPlayerOpWcResBid          = MakeHash("WORLD_CONGRESS_RESOLUTION_BID"); // 0x4F830671u
inline constexpr uint32_t    kHashPlayerOpWcResVote         = MakeHash("WORLD_CONGRESS_RESOLUTION_VOTE"); // 0xB0CFD998u
inline constexpr uint32_t    kHashPlayerOpWcResSelection    = MakeHash("WORLD_CONGRESS_RESOLUTION_SELECTION"); // 0x89885D57u
inline constexpr uint32_t    kHashPlayerOpWcDiscVote        = MakeHash("WORLD_CONGRESS_DISCUSSION_VOTE"); // 0x456CA949u
inline constexpr uint32_t    kHashPlayerOpWcDiscSelection   = MakeHash("WORLD_CONGRESS_DISCUSSION_SELECTION"); // 0xE4D75DE3u
inline constexpr uint32_t    kHashPlayerOpWcSubmitTurn      = MakeHash("WORLD_CONGRESS_SUBMIT_TURN");   // 0x35239B93u
inline constexpr uint32_t    kHashPlayerOpExecuteScript     = MakeHash("EXECUTE_SCRIPT");               // 0xC665AD08u
inline constexpr uint32_t    kHashPlayerOpStartObserverMode = MakeHash("START_OBSERVER_MODE");          // 0xDAA47655u
inline constexpr uint32_t    kHashPlayerOpNameCorporation   = MakeHash("NAME_CORPORATION");             // 0x14180186u
inline constexpr uint32_t    kHashPlayerOpComplimentPride   = MakeHash("COMPLIMENT_PRIDE_MOMENT");      // 0x9FC14F7Au
inline constexpr uint32_t    kHashPlayerOpWcIndicateDesire  = MakeHash("WORLD_CONGRESS_INDICATE_DESIRE"); // 0x20260530u
inline constexpr uint32_t    kHashPlayerOpWcLookedAtAvail   = MakeHash("WORLD_CONGRESS_LOOKED_AT_AVAILABLE"); // 0x1B75025Au
inline constexpr uint32_t    kHashPlayerOpHireClan          = MakeHash("HIRE_CLAN");                    // 0x93D53977u
inline constexpr uint32_t    kHashPlayerOpBribeClan         = MakeHash("BRIBE_CLAN");                   // 0x5229C613u
inline constexpr uint32_t    kHashPlayerOpRansomClan        = MakeHash("RANSOM_CLAN");                  // 0x3BCABF44u
inline constexpr uint32_t    kHashPlayerOpInciteClan        = MakeHash("INCITE_CLAN");                  // 0xD2A827ABu
inline constexpr uint32_t    kHashCityOpBuild               = MakeHash("CITYOPERATION_BUILD");          // 0x2C0F4A46u
inline constexpr uint32_t    kHashCityCmdPurchase           = MakeHash("PURCHASE");                     // 0x58DBB288u (City::Commands::Purchase::Purchase 0x6802F0)
inline constexpr uint32_t    kHashCityCmdRangeAttack        = MakeHash("CITYCOMMAND_RANGE_ATTACK");     // 0x8ABCCCC1u
inline constexpr uint32_t    kHashCityCmdSetFocus           = MakeHash("CITYCOMMAND_SET_FOCUS");        // 0x8D20552Au
inline constexpr uint32_t    kHashCityCmdDestroy            = MakeHash("CITYCOMMAND_DESTROY");          // 0x7B72D9EAu
inline constexpr uint32_t    kHashCityCmdNameCity           = MakeHash("CITYCOMMAND_NAME_CITY");        // 0xD79111D4u
inline constexpr uint32_t    kHashCityCmdSwapTileOwner      = MakeHash("CITYCOMMAND_SWAP_TILE_OWNER");  // 0xB894D3B7u
inline constexpr uint32_t    kHashCityCmdWmdStrike          = MakeHash("CITYCOMMAND_WMD_STRIKE");       // 0x28A1A8D9u
inline constexpr uint32_t    kHashUnitCmdCancel             = MakeHash("UNITCOMMAND_CANCEL");           // 0x1FC9AF6Du
inline constexpr uint32_t    kHashUnitCmdDelete             = MakeHash("UNITCOMMAND_DELETE");           // 0x73CD1698u
inline constexpr uint32_t    kHashUnitCmdPromote            = MakeHash("UNITCOMMAND_PROMOTE");          // 0xB4EDD43Fu
inline constexpr uint32_t    kHashUnitCmdUpgrade            = MakeHash("UNITCOMMAND_UPGRADE");          // 0xD34B69C0u
inline constexpr uint32_t    kHashUnitCmdCondemnHeretic     = MakeHash("UNITCOMMAND_CONDEMN_HERETIC");  // 0xDC60E164u
inline constexpr uint32_t    kHashUnitCmdAutomate           = MakeHash("UNITCOMMAND_AUTOMATE");         // 0x353E51F5u
inline constexpr uint32_t    kHashUnitCmdWake               = MakeHash("UNITCOMMAND_WAKE");             // 0x0BF458E5u
inline constexpr uint32_t    kHashUnitCmdStopAutomation     = MakeHash("UNITCOMMAND_STOP_AUTOMATION");  // 0x9C9E40C4u
inline constexpr uint32_t    kHashUnitCmdGift               = MakeHash("UNITCOMMAND_GIFT");             // 0x8AE0007Du
inline constexpr uint32_t    kHashUnitCmdEnterFormation     = MakeHash("UNITCOMMAND_ENTER_FORMATION");  // 0xC9903C80u
inline constexpr uint32_t    kHashUnitCmdExitFormation      = MakeHash("UNITCOMMAND_EXIT_FORMATION");   // 0xFCFE4C4Du
inline constexpr uint32_t    kHashUnitCmdFormCorps          = MakeHash("UNITCOMMAND_FORM_CORPS");       // 0x1D13421Du
inline constexpr uint32_t    kHashUnitCmdFormArmy           = MakeHash("UNITCOMMAND_FORM_ARMY");        // 0xAE2337D1u
inline constexpr uint32_t    kHashUnitCmdPlunderTradeRoute  = MakeHash("UNITCOMMAND_PLUNDER_TRADE_ROUTE"); // 0x5EA751E8u
inline constexpr uint32_t    kHashUnitCmdNameUnit           = MakeHash("UNITCOMMAND_NAME_UNIT");        // 0xAD2ECAD4u
inline constexpr uint32_t    kHashUnitCmdActivateGp         = MakeHash("UNITCOMMAND_ACTIVATE_GREAT_PERSON"); // 0x165502D8u
inline constexpr uint32_t    kHashUnitCmdBuildingProd       = MakeHash("UNITCOMMAND_BUILDING_PRODUCTION"); // 0xFD1BD244u
inline constexpr uint32_t    kHashUnitCmdDistrictProd       = MakeHash("UNITCOMMAND_DISTRICT_PRODUCTION"); // 0xB8E60F7Fu
inline constexpr uint32_t    kHashUnitCmdWonderProd         = MakeHash("UNITCOMMAND_WONDER_PRODUCTION"); // 0x666D2D87u
inline constexpr uint32_t    kHashUnitCmdProjectProd        = MakeHash("UNITCOMMAND_PROJECT_PRODUCTION"); // 0xB3EC17D3u
inline constexpr uint32_t    kHashUnitCmdHarvestWonder      = MakeHash("UNITCOMMAND_HARVEST_WONDER");   // 0x0F423544u
inline constexpr uint32_t    kHashUnitCmdAirlift            = MakeHash("UNITCOMMAND_AIRLIFT");          // 0x2A50A9D8u
inline constexpr uint32_t    kHashUnitCmdParadrop           = MakeHash("UNITCOMMAND_PARADROP");         // 0xD854F833u
inline constexpr uint32_t    kHashUnitCmdPriorityTarget     = MakeHash("UNITCOMMAND_PRIORITY_TARGET");  // 0x940A6C81u
inline constexpr uint32_t    kHashUnitCmdMoveJump           = MakeHash("UNITCOMMAND_MOVE_JUMP");        // 0x9FF82652u
inline constexpr uint32_t    kHashUnitCmdSpreadDissent      = MakeHash("UNITCOMMAND_SPREAD_DISSENT");   // 0xB45E3413u
inline constexpr uint32_t    kHashUnitCmdAreaDamageHeal     = MakeHash("UNITCOMMAND_AREA_DAMAGE_HEAL"); // 0x2B5D4664u
inline constexpr uint32_t    kHashUnitCmdCompleteDistrict   = MakeHash("UNITCOMMAND_COMPLETE_DISTRICT"); // 0xCC3352ACu
inline constexpr uint32_t    kHashUnitCmdCreateRandomRes    = MakeHash("UNITCOMMAND_CREATE_RANDOM_RESOURCE"); // 0xDFDA903Bu
inline constexpr uint32_t    kHashUnitCmdDestroyDev         = MakeHash("UNITCOMMAND_DESTROY_DEVELOPMENT"); // 0x55FBB654u
inline constexpr uint32_t    kHashUnitCmdExecuteScript      = MakeHash("UNITCOMMAND_EXECUTE_SCRIPT");   // 0x4D75CF01u
inline constexpr uint32_t    kHashUnitCmdForceLevyMilitary  = MakeHash("UNITCOMMAND_FORCE_LEVY_MILITARY"); // 0xE6A84CBEu
inline constexpr uint32_t    kHashUnitCmdGrantEnvoy         = MakeHash("UNITCOMMAND_GRANT_ENVOY");      // 0xBD267D77u
inline constexpr uint32_t    kHashUnitCmdKillWeakerUnit     = MakeHash("UNITCOMMAND_KILL_WEAKER_UNIT"); // 0x19D6E65Cu
inline constexpr uint32_t    kHashUnitCmdNavalGoldRaid      = MakeHash("UNITCOMMAND_NAVAL_GOLD_RAID");  // 0x9B988476u
inline constexpr uint32_t    kHashUnitCmdPetTheDog          = MakeHash("UNITCOMMAND_PET_THE_DOG");      // 0xBA044881u
inline constexpr uint32_t    kHashUnitCmdRandomTechBoost    = MakeHash("UNITCOMMAND_RANDOM_TECH_BOOST"); // 0xA3ACD12Fu
inline constexpr uint32_t    kHashUnitCmdReleaseLevy        = MakeHash("UNITCOMMAND_RELEASE_LEVY");     // 0xA366B090u
inline constexpr uint32_t    kHashUnitCmdResourceInspire    = MakeHash("UNITCOMMAND_RESOURCE_INSPIRE"); // 0x5EA3895Fu
inline constexpr uint32_t    kHashUnitCmdRestoreUnitMoves   = MakeHash("UNITCOMMAND_RESTORE_UNIT_MOVES"); // 0x5FB835B2u
inline constexpr uint32_t    kHashUnitCmdTransformUnit      = MakeHash("UNITCOMMAND_TRANSFORM_UNIT");   // 0xA46EFBB1u
inline constexpr uint32_t    kHashUnitCmdTreatClanDisperse  = MakeHash("UNITCOMMAND_TREAT_WITH_CLAN_DISPERSE"); // 0x25EB8706u
inline constexpr uint32_t    kHashUnitCmdTreatClanRaid      = MakeHash("UNITCOMMAND_TREAT_WITH_CLAN_RAID"); // 0xAD4CD51Eu
inline constexpr uint32_t    kHashUnitOpMoveTo              = MakeHash("UNITOPERATION_MOVE_TO");        // 0x580F2F68u
inline constexpr uint32_t    kHashUnitOpMoveToUnit          = MakeHash("UNITOPERATION_MOVE_TO_UNIT");   // 0x59047564u
inline constexpr uint32_t    kHashUnitOpRouteTo             = MakeHash("UNITOPERATION_ROUTE_TO");       // 0x411AC6DFu
inline constexpr uint32_t    kHashUnitOpFoundCity           = MakeHash("UNITOPERATION_FOUND_CITY");     // 0x5733AC6Cu
inline constexpr uint32_t    kHashUnitOpHeal                = MakeHash("UNITOPERATION_HEAL");           // 0x7EB896FBu
inline constexpr uint32_t    kHashUnitOpFortify             = MakeHash("UNITOPERATION_FORTIFY");        // 0xD3A6F7E8u
inline constexpr uint32_t    kHashUnitOpAlert               = MakeHash("UNITOPERATION_ALERT");          // 0xE547BC17u
inline constexpr uint32_t    kHashUnitOpSleep               = MakeHash("UNITOPERATION_SLEEP");          // 0xFD89387Au
inline constexpr uint32_t    kHashUnitOpSkipTurn            = MakeHash("UNITOPERATION_SKIP_TURN");      // 0x2C681908u
inline constexpr uint32_t    kHashUnitOpWaitFor             = MakeHash("UNITOPERATION_WAIT_FOR");       // 0xCBB2F941u
inline constexpr uint32_t    kHashUnitOpAutomateExplore     = MakeHash("UNITOPERATION_AUTOMATE_EXPLORE"); // 0x9C0B44C6u
inline constexpr uint32_t    kHashUnitOpRangeAttack         = MakeHash("UNITOPERATION_RANGE_ATTACK");   // 0x09D0292Au
inline constexpr uint32_t    kHashUnitOpAirAttack           = MakeHash("UNITOPERATION_AIR_ATTACK");     // 0x1F633B1Eu
inline constexpr uint32_t    kHashUnitOpWmdStrike           = MakeHash("UNITOPERATION_WMD_STRIKE");     // 0x98ECA9EAu
inline constexpr uint32_t    kHashUnitOpCoastalRaid         = MakeHash("UNITOPERATION_COASTAL_RAID");   // 0xCFB9B561u
inline constexpr uint32_t    kHashUnitOpPillage             = MakeHash("UNITOPERATION_PILLAGE");        // 0x4885D724u
inline constexpr uint32_t    kHashUnitOpPillageRoute        = MakeHash("UNITOPERATION_PILLAGE_ROUTE");  // 0xCD8CD1EEu
inline constexpr uint32_t    kHashUnitOpDeploy              = MakeHash("UNITOPERATION_DEPLOY");         // 0x14153AA4u
inline constexpr uint32_t    kHashUnitOpRebase              = MakeHash("UNITOPERATION_REBASE");         // 0xC124D677u
inline constexpr uint32_t    kHashUnitOpEmbark              = MakeHash("UNITOPERATION_EMBARK");         // 0x1124B3D3u
inline constexpr uint32_t    kHashUnitOpDisembark           = MakeHash("UNITOPERATION_DISEMBARK");      // 0x324E52E7u
inline constexpr uint32_t    kHashUnitOpSwapUnits           = MakeHash("UNITOPERATION_SWAP_UNITS");     // 0x7FA205D1u
inline constexpr uint32_t    kHashUnitOpUpgrade             = MakeHash("UNITOPERATION_UPGRADE");        // 0xD25FE9AEu
inline constexpr uint32_t    kHashUnitOpRetrain             = MakeHash("UNITOPERATION_RETRAIN");        // 0x41DF0E9Fu
inline constexpr uint32_t    kHashUnitOpBuildImprovement    = MakeHash("UNITOPERATION_BUILD_IMPROVEMENT"); // 0x1D60E778u
inline constexpr uint32_t    kHashUnitOpBuildImprAdjacent   = MakeHash("UNITOPERATION_BUILD_IMPROVEMENT_ADJACENT"); // 0x38541AC6u
inline constexpr uint32_t    kHashUnitOpBuildRoute          = MakeHash("UNITOPERATION_BUILD_ROUTE");    // 0x06E68AEFu
inline constexpr uint32_t    kHashUnitOpRemoveImprovement   = MakeHash("UNITOPERATION_REMOVE_IMPROVEMENT"); // 0xB1A33524u
inline constexpr uint32_t    kHashUnitOpRemoveFeature       = MakeHash("UNITOPERATION_REMOVE_FEATURE"); // 0xD1FDE2E6u
inline constexpr uint32_t    kHashUnitOpHarvestResource     = MakeHash("UNITOPERATION_HARVEST_RESOURCE"); // 0xF4027ACCu
inline constexpr uint32_t    kHashUnitOpPlantForest         = MakeHash("UNITOPERATION_PLANT_FOREST");   // 0x2C5B585Eu
inline constexpr uint32_t    kHashUnitOpRepair              = MakeHash("UNITOPERATION_REPAIR");         // 0x08CA367Fu
inline constexpr uint32_t    kHashUnitOpRepairRoute         = MakeHash("UNITOPERATION_REPAIR_ROUTE");   // 0x0D9C021Eu
inline constexpr uint32_t    kHashUnitOpRestRepair          = MakeHash("UNITOPERATION_REST_REPAIR");    // 0x7D63187Bu
inline constexpr uint32_t    kHashUnitOpClearContamination  = MakeHash("UNITOPERATION_CLEAR_CONTAMINATION"); // 0x9582AB1Eu
inline constexpr uint32_t    kHashUnitOpDesignatePark       = MakeHash("UNITOPERATION_DESIGNATE_PARK"); // 0x3D7D2377u
inline constexpr uint32_t    kHashUnitOpExcavate            = MakeHash("UNITOPERATION_EXCAVATE");       // 0x5C533ACCu
inline constexpr uint32_t    kHashUnitOpMakeTradeRoute      = MakeHash("UNITOPERATION_MAKE_TRADE_ROUTE"); // 0x8374D954u
inline constexpr uint32_t    kHashUnitOpTeleportTo          = MakeHash("UNITOPERATION_TELEPORT_TO");    // 0xC8CE5DFBu
inline constexpr uint32_t    kHashUnitOpTeleportToCity      = MakeHash("UNITOPERATION_TELEPORT_TO_CITY"); // 0x1E5838B9u
inline constexpr uint32_t    kHashUnitOpFoundReligion       = MakeHash("UNITOPERATION_FOUND_RELIGION"); // 0xC72FE8FBu
inline constexpr uint32_t    kHashUnitOpEvangelizeBelief    = MakeHash("UNITOPERATION_EVANGELIZE_BELIEF"); // 0xA4A61AEDu
inline constexpr uint32_t    kHashUnitOpLaunchInquisition   = MakeHash("UNITOPERATION_LAUNCH_INQUISITION"); // 0xBCC1D2A7u
inline constexpr uint32_t    kHashUnitOpSpreadReligion      = MakeHash("UNITOPERATION_SPREAD_RELIGION"); // 0x5EEA3A1Au
inline constexpr uint32_t    kHashUnitOpRemoveHeresy        = MakeHash("UNITOPERATION_REMOVE_HERESY");  // 0xE24F39A9u
inline constexpr uint32_t    kHashUnitOpReligiousHeal       = MakeHash("UNITOPERATION_RELIGIOUS_HEAL"); // 0xB2BDB074u
inline constexpr uint32_t    kHashUnitOpConvertBarbarians   = MakeHash("UNITOPERATION_CONVERT_BARBARIANS"); // 0x4CAB9003u
inline constexpr uint32_t    kHashUnitOpTourismBomb         = MakeHash("UNITOPERATION_TOURISM_BOMB");   // 0x852CE4DFu
inline constexpr uint32_t    kHashUnitOpSpyCounterspy       = MakeHash("UNITOPERATION_SPY_COUNTERSPY"); // 0x886FFCD1u
inline constexpr uint32_t    kHashUnitOpSpyListeningPost    = MakeHash("UNITOPERATION_SPY_LISTENING_POST"); // 0xC70C4768u
inline constexpr uint32_t    kHashUnitOpSpyGainSources      = MakeHash("UNITOPERATION_SPY_GAIN_SOURCES"); // 0xED72B77Du
inline constexpr uint32_t    kHashUnitOpSpySiphonFunds      = MakeHash("UNITOPERATION_SPY_SIPHON_FUNDS"); // 0x223EEA54u
inline constexpr uint32_t    kHashUnitOpSpyStealTechBoost   = MakeHash("UNITOPERATION_SPY_STEAL_TECH_BOOST"); // 0xD8687469u
inline constexpr uint32_t    kHashUnitOpSpySabotageProd     = MakeHash("UNITOPERATION_SPY_SABOTAGE_PRODUCTION"); // 0x09C1ECC1u
inline constexpr uint32_t    kHashUnitOpSpyDisruptRocketry  = MakeHash("UNITOPERATION_SPY_DISRUPT_ROCKETRY"); // 0xC31647E8u
inline constexpr uint32_t    kHashUnitOpSpyGreatWorkHeist   = MakeHash("UNITOPERATION_SPY_GREAT_WORK_HEIST"); // 0x1CF0D742u
inline constexpr uint32_t    kHashUnitOpSpyRecruitPartisans = MakeHash("UNITOPERATION_SPY_RECRUIT_PARTISANS"); // 0xD575985Bu
inline constexpr uint32_t    kHashUnitOpSpyFomentUnrest     = MakeHash("UNITOPERATION_SPY_FOMENT_UNREST"); // 0xA5D4E1A9u
inline constexpr uint32_t    kHashUnitOpSpyNeutralizeGov    = MakeHash("UNITOPERATION_SPY_NEUTRALIZE_GOVERNOR"); // 0xC08A9AD9u
inline constexpr uint32_t    kHashUnitOpSpyFabricateScandal = MakeHash("UNITOPERATION_SPY_FABRICATE_SCANDAL"); // 0x96B7DF5Au
inline constexpr uint32_t    kHashUnitOpSpyBreachDam        = MakeHash("UNITOPERATION_SPY_BREACH_DAM"); // 0xF4921FDCu
inline constexpr uint32_t    kHashUnitOpSpyTravelNewCity    = MakeHash("UNITOPERATION_SPY_TRAVEL_NEW_CITY"); // 0xB2CCA377u
inline constexpr uint32_t    kHashUnitOpCauseDisaster       = MakeHash("UNITOPERATION_CAUSE_DISASTER"); // 0xA92585ADu
inline constexpr uint32_t    kHashUnitOpExecuteScript       = MakeHash("UNITOPERATION_EXECUTE_SCRIPT"); // 0xA590BA46u
inline constexpr uint32_t    kHashUnitOpSoothsayerSacrifice = MakeHash("UNITOPERATION_SOOTHSAYER_SACRIFICE"); // 0x6E290AF6u
inline constexpr uint32_t    kHashUnitOpSpyZombify          = MakeHash("UNITOPERATION_SPY_ZOMBIFY");    // 0x8C676517u
inline constexpr uint32_t    kHashParamX0                   = MakeHash("PARAM_X0");
inline constexpr uint32_t    kHashParamY0                   = MakeHash("PARAM_Y0");
inline constexpr uint32_t    kHashParamX1                   = MakeHash("PARAM_X1");
inline constexpr uint32_t    kHashParamY1                   = MakeHash("PARAM_Y1");
inline constexpr uint32_t    kHashParamUnitType             = MakeHash("PARAM_UNIT_TYPE");
inline constexpr uint32_t    kHashParamBuildingType         = MakeHash("PARAM_BUILDING_TYPE");
inline constexpr uint32_t    kHashParamDistrictType         = MakeHash("PARAM_DISTRICT_TYPE");
inline constexpr uint32_t    kHashParamProjectType          = MakeHash("PARAM_PROJECT_TYPE");
inline constexpr uint32_t    kHashParamYieldType            = MakeHash("PARAM_YIELD_TYPE");
inline constexpr uint32_t    kHashParamTechType             = MakeHash("PARAM_TECH_TYPE");
inline constexpr uint32_t    kHashParamCivicType            = MakeHash("PARAM_CIVIC_TYPE");
inline constexpr uint32_t    kHashParamManageCitizen        = MakeHash("PARAM_MANAGE_CITIZEN");
inline constexpr uint32_t    kHashParamSwapTileOwner        = MakeHash("PARAM_SWAP_TILE_OWNER");
inline constexpr uint32_t    kHashParamQueueLocation        = MakeHash("PARAM_QUEUE_LOCATION");
inline constexpr uint32_t    kHashParamQueueSourceLocation  = MakeHash("PARAM_QUEUE_SOURCE_LOCATION");
inline constexpr uint32_t    kHashParamQueueDestLocation    = MakeHash("PARAM_QUEUE_DESTINATION_LOCATION");
inline constexpr uint32_t    kHashActivityAwake             = MakeHash("ACTIVITY_AWAKE");               // 0x6B25012Eu
inline constexpr uint32_t    kHashActivityHold              = MakeHash("ACTIVITY_HOLD");                // 0x047C048Bu
inline constexpr uint32_t    kHashActivitySleep             = MakeHash("ACTIVITY_SLEEP");               // 0x024A74EBu
inline constexpr uint32_t    kHashActivitySentry            = MakeHash("ACTIVITY_SENTRY");              // 0xD0AED661u
inline constexpr uint32_t    kHashActivityHeal              = MakeHash("ACTIVITY_HEAL");                // 0xB29E7722u
inline constexpr uint32_t    kHashActivityIntercept         = MakeHash("ACTIVITY_INTERCEPT");           // 0x5FF1BBDFu
inline constexpr uint32_t    kHashActivityJump              = MakeHash("ACTIVITY_JUMP");                // 0xBC050F9Au
inline constexpr uint32_t    kHashActivityOperation         = MakeHash("ACTIVITY_OPERATION");           // 0x490CC8E1u
[[deprecated("ACTIVITY_EXPLORE is not in GameCore::UnitActivityTypes; automated exploration uses kHashUnitOpAutomateExplore / kHashActivityOperation")]]
inline constexpr uint32_t    kHashActivityExplore           = MakeHash("ACTIVITY_EXPLORE");
inline constexpr uint32_t    kHashYieldFood                 = MakeHash("YIELD_FOOD");
inline constexpr uint32_t    kHashYieldProduction           = MakeHash("YIELD_PRODUCTION");
inline constexpr uint32_t    kHashYieldGold                 = MakeHash("YIELD_GOLD");
inline constexpr uint32_t    kHashYieldScience              = MakeHash("YIELD_SCIENCE");
inline constexpr uint32_t    kHashYieldCulture              = MakeHash("YIELD_CULTURE");
inline constexpr uint32_t    kHashYieldFaith                = MakeHash("YIELD_FAITH");
inline constexpr uint32_t    kHashBeliefClassPantheon       = MakeHash("BELIEF_CLASS_PANTHEON");        // 0x7FA7256Eu
inline constexpr uint32_t    kHashBeliefClassFollower       = MakeHash("BELIEF_CLASS_FOLLOWER");        // 0xE48FE0B5u
inline constexpr uint32_t    kHashBeliefClassWorship        = MakeHash("BELIEF_CLASS_WORSHIP");         // 0x2BFF8A3Fu
inline constexpr uint32_t    kHashBeliefClassFounder        = MakeHash("BELIEF_CLASS_FOUNDER");         // 0xB1A49953u
inline constexpr uint32_t    kHashBeliefClassEnhancer       = MakeHash("BELIEF_CLASS_ENHANCER");        // 0x0CE5068Cu
}  // namespace civ6_xp2_abi::offsets
