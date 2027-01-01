#pragma once

// Clean-room C++20 opt-in Host & Serialization ABI definitions for Civilization VI:
// Gathering Storm (XP2) single-player modding / headless host interoperability
// (x86-64; tested on build 1.0.12.74).
//
// Design constraints:
//   - Pure C++20 constexpr header: zero Windows headers, zero STL, zero runtime logic,
//     zero static destructors, zero machine-code bytes.
//   - Uses POD structs + vtable slot indices (no C++ `virtual ~T()` interfaces, avoiding
//     MSVC 1-slot vs. Itanium/MinGW 2-slot virtual destructor ABI mismatches).

#include "CivHash.h"
#include "GameCoreXP2Abi.h"

#include <cstddef>
#include <cstdint>

namespace civ6_xp2_abi::host {

// ---------------------------------------------------------------------------
// Host & Serialization POD Structs (x64 MSVC layout)
// ---------------------------------------------------------------------------

struct Guid {
    uint32_t data1    = 0u;    // +0x00
    uint16_t data2    = 0u;    // +0x04
    uint16_t data3    = 0u;    // +0x06
    uint8_t  data4[8] = {};    // +0x08
};
static_assert(sizeof(Guid) == 16, "Guid must be 16 bytes");
static_assert(offsetof(Guid, data1) == 0x00, "Guid::data1 offset mismatch");
static_assert(offsetof(Guid, data2) == 0x04, "Guid::data2 offset mismatch");
static_assert(offsetof(Guid, data3) == 0x06, "Guid::data3 offset mismatch");
static_assert(offsetof(Guid, data4) == 0x08, "Guid::data4 offset mismatch");

// Verified IEngineUtility1::QueryInterface GUIDs
inline constexpr Guid kGuidEngineUtility1A = {
    0xD70014AEu, 0xD960u, 0x4668u, {0xBDu, 0x97u, 0x88u, 0xA9u, 0xC5u, 0xB3u, 0x6Bu, 0x9Au}
};
inline constexpr Guid kGuidEngineUtility1B = {
    0x27CE99C2u, 0x78A8u, 0x41D5u, {0x91u, 0xA2u, 0x56u, 0x7Cu, 0x08u, 0x3Eu, 0x47u, 0xAFu}
};

// Platform::MemoryBuffer (0x20 B)
struct MemoryBuffer {
    uint8_t* bytes    = nullptr;  // +0x00 m_pBytes
    uint64_t offset   = 0u;       // +0x08 m_nOffset
    uint64_t capacity = 0u;       // +0x10 m_nCapacity
    void*    alloc    = nullptr;  // +0x18 m_pAlloc (Platform::Allocator*)
};
static_assert(sizeof(MemoryBuffer) == 0x20, "MemoryBuffer must be 32 bytes");
static_assert(offsetof(MemoryBuffer, bytes) == 0x00, "MemoryBuffer::bytes offset mismatch");
static_assert(offsetof(MemoryBuffer, offset) == 0x08, "MemoryBuffer::offset offset mismatch");
static_assert(offsetof(MemoryBuffer, capacity) == 0x10, "MemoryBuffer::capacity offset mismatch");
static_assert(offsetof(MemoryBuffer, alloc) == 0x18, "MemoryBuffer::alloc offset mismatch");

// fastdelegate::FastDelegate1<Platform::MemoryBuffer&, void> (0x10 B)
struct FastDelegate1MemBuf {
    void* obj = nullptr;                                                // +0x00
    void (CIV6_XP2_ABI_CALL* fn)(void* obj, MemoryBuffer& buf) = nullptr;  // +0x08
};
static_assert(sizeof(FastDelegate1MemBuf) == 0x10, "FastDelegate1MemBuf must be 16 bytes");
static_assert(offsetof(FastDelegate1MemBuf, obj) == 0x00, "FastDelegate1MemBuf::obj offset mismatch");
static_assert(offsetof(FastDelegate1MemBuf, fn) == 0x08, "FastDelegate1MemBuf::fn offset mismatch");

// Serialization::IStream::ReadRequest (0x28 B)
struct StreamReadRequest {
    uint64_t            start     = ~uint64_t{0};  // +0x00 m_uiStart (~0ULL = current stream offset)
    uint64_t            size      = 0u;            // +0x08 m_uiSize
    uint64_t            alignment = 0u;            // +0x10 m_uiAlignment
    FastDelegate1MemBuf callback  = {};            // +0x18 m_Callback
};
static_assert(sizeof(StreamReadRequest) == 0x28, "StreamReadRequest must be 40 bytes");
static_assert(offsetof(StreamReadRequest, start) == 0x00, "StreamReadRequest::start offset mismatch");
static_assert(offsetof(StreamReadRequest, size) == 0x08, "StreamReadRequest::size offset mismatch");
static_assert(offsetof(StreamReadRequest, alignment) == 0x10, "StreamReadRequest::alignment offset mismatch");
static_assert(offsetof(StreamReadRequest, callback) == 0x18, "StreamReadRequest::callback offset mismatch");

// Serialization::MemoryOStream / MemoryIStream binary header (0x28 B)
struct MemoryStreamHeader {
    void* const* vtable = nullptr;  // +0x00
    MemoryBuffer buffer = {};       // +0x08 m_Buffer
};
static_assert(sizeof(MemoryStreamHeader) == 0x28, "MemoryStreamHeader must be 40 bytes");
static_assert(offsetof(MemoryStreamHeader, vtable) == 0x00, "MemoryStreamHeader::vtable offset mismatch");
static_assert(offsetof(MemoryStreamHeader, buffer) == 0x08, "MemoryStreamHeader::buffer offset mismatch");

// Platform::TempHeap (0x80 B, 64-byte aligned; memHead == nullptr triggers clean fallback allocator)
struct alignas(64) TempHeap {
    uint8_t  lock[64]      = {};       // +0x00 Platform::ReadWriteLock m_Lock
    uint8_t* memHead       = nullptr;  // +0x40 m_pMemHead
    int32_t  currentOffset = 0;        // +0x48 m_uiCurrentOffset
    uint32_t pad4c         = 0u;       // +0x4C
    uint64_t capacity      = 0u;       // +0x50 m_uiCapacity
    uint32_t flags         = 0u;       // +0x58 m_dwFlags
    uint8_t  pad5c[0x24]   = {};       // +0x5C
};
static_assert(sizeof(TempHeap) == 0x80, "TempHeap must be 128 bytes");
static_assert(alignof(TempHeap) == 64, "TempHeap must be 64-byte aligned");
static_assert(offsetof(TempHeap, memHead) == 0x40, "TempHeap::memHead offset mismatch");
static_assert(offsetof(TempHeap, currentOffset) == 0x48, "TempHeap::currentOffset offset mismatch");
static_assert(offsetof(TempHeap, capacity) == 0x50, "TempHeap::capacity offset mismatch");
static_assert(offsetof(TempHeap, flags) == 0x58, "TempHeap::flags offset mismatch");

// Minimum zeroed telemetry ring-buffer size expected by EXP_GetTelemetryEventSystem (spinlock at +0x806200)
inline constexpr std::size_t kMinTelemetryBufferBytes = 9u * 1024u * 1024u;

// ---------------------------------------------------------------------------
// Vtable Slot Indices (MSVC x64 1-slot destructor convention)
// ---------------------------------------------------------------------------

// GameCore::Exports::Context (IContext1, 80 slots; returned by rva::kDllCreateGameContext)
namespace context_vtbl {
inline constexpr std::size_t kSlotCount                 = 80;
inline constexpr std::size_t kQueryInterface            = 0;
inline constexpr std::size_t kGetDllGuid                = 2;
inline constexpr std::size_t kGetDllVersion             = 3;
inline constexpr std::size_t kGetSerializationVersion   = 4;
inline constexpr std::size_t kInitialize                = 5;
inline constexpr std::size_t kUninitialize              = 6;
inline constexpr std::size_t kIsInitialized             = 7;
inline constexpr std::size_t kStartupGame               = 8;
inline constexpr std::size_t kShutdownGame              = 9;
inline constexpr std::size_t kInitializeDatabase        = 10;
inline constexpr std::size_t kValidateDatabase          = 11;
inline constexpr std::size_t kSetEngineUtility          = 12;
inline constexpr std::size_t kGetScriptSystemUtility    = 13;
inline constexpr std::size_t kGetMaxPlayers             = 14;
inline constexpr std::size_t kGetLocalPlayer            = 15;
inline constexpr std::size_t kGetLocalObserver          = 16;
inline constexpr std::size_t kUpdate                    = 17;  // drives Autoplay::Manager::Update
inline constexpr std::size_t kGetGame                   = 18;
inline constexpr std::size_t kGetMap                    = 21;
inline constexpr std::size_t kGetPlayer                 = 23;
inline constexpr std::size_t kSetConfiguration          = 36;
inline constexpr std::size_t kGetConfiguration          = 37;
inline constexpr std::size_t kInitializeNewGame         = 38;
inline constexpr std::size_t kInitializeSyncRandomSeed  = 43;
inline constexpr std::size_t kPostInitialize            = 44;
inline constexpr std::size_t kSave                      = 45;
inline constexpr std::size_t kLoad                      = 46;
inline constexpr std::size_t kRestoreVisualState        = 47;
inline constexpr std::size_t kInitializeVisualState     = 48;
inline constexpr std::size_t kRequestActionWithParams   = 63;
inline constexpr std::size_t kRequestAction             = 64;
inline constexpr std::size_t kRequestUnitOperation      = 65;
inline constexpr std::size_t kRequestPlayerOperation    = 67;
inline constexpr std::size_t kCanStartPlayerOperation   = 68;
inline constexpr std::size_t kReceiveMessage            = 69;
inline constexpr std::size_t kQueueMessage              = 70;
inline constexpr std::size_t kProcessMessages           = 71;
inline constexpr std::size_t kHasPendingMessages        = 72;
}  // namespace context_vtbl

// GameCore::Exports::Game (IGame1, 41 slots; rva::kVtblExportsGame)
namespace game_vtbl {
inline constexpr std::size_t kSlotCount                 = 41;
inline constexpr std::size_t kQueryInterface            = 0;
inline constexpr std::size_t kDestroy                   = 1;
inline constexpr std::size_t kInitialize                = 2;
inline constexpr std::size_t kUninitialize              = 3;
inline constexpr std::size_t kUpdate                    = 6;   // drives Game::Processor::Update
inline constexpr std::size_t kIsAiProcessing            = 22;
inline constexpr std::size_t kIsTurnProcessing          = 23;
inline constexpr std::size_t kIsHumanFirstActivated     = 24;
inline constexpr std::size_t kGetCurrentPhase           = 26;
inline constexpr std::size_t kGetCurrentTurn            = 29;
inline constexpr std::size_t kNeedsTurnAdvance          = 30;
inline constexpr std::size_t kGetMaxTurns               = 31;
inline constexpr std::size_t kSetMaxTurns               = 32;
inline constexpr std::size_t kGetEndTurn                = 33;
inline constexpr std::size_t kGetLocalPlayer            = 37;
inline constexpr std::size_t kObserverCanSeePlayer      = 38;
}  // namespace game_vtbl

// Serialization::IStream (12 slots; rva::kVtblMemoryIStream)
namespace istream_vtbl {
inline constexpr std::size_t kSlotCount                 = 12;
inline constexpr std::size_t kScalarDeletingDtor        = 0;
inline constexpr std::size_t kIsOpen                    = 1;
inline constexpr std::size_t kGetSize                   = 2;
inline constexpr std::size_t kGetOffset                 = 3;
inline constexpr std::size_t kSetOffset                 = 4;
inline constexpr std::size_t kReadBuffer                = 5;
inline constexpr std::size_t kReadIntoPtr               = 6;
inline constexpr std::size_t kReadWithAllocator         = 7;
inline constexpr std::size_t kFlush                     = 8;
inline constexpr std::size_t kClose                     = 9;
inline constexpr std::size_t kCanSeek                   = 11;
}  // namespace istream_vtbl

// Serialization::OStream (7 slots; rva::kVtblMemoryOStream)
namespace ostream_vtbl {
inline constexpr std::size_t kSlotCount                 = 7;
inline constexpr std::size_t kScalarDeletingDtor        = 0;
inline constexpr std::size_t kIsOpen                    = 1;
inline constexpr std::size_t kGetOffset                 = 2;
inline constexpr std::size_t kSetOffset                 = 3;
inline constexpr std::size_t kWriteBuffer               = 4;
inline constexpr std::size_t kWritePtr                  = 5;
inline constexpr std::size_t kCanSeek                   = 6;
}  // namespace ostream_vtbl

// GameCore::Interfaces::IEngineUtility1 (46 host-implemented slots)
namespace engine_utility_vtbl {
inline constexpr std::size_t kSlotCount                 = 46;
inline constexpr std::size_t kQueryInterface            = 0;
inline constexpr std::size_t kDestroy                   = 1;
inline constexpr std::size_t kGetScriptSystem           = 2;
inline constexpr std::size_t kGetLoggingManager         = 3;
inline constexpr std::size_t kGetAchievements           = 4;
inline constexpr std::size_t kGetGameSummary                 = 5;
inline constexpr std::size_t kHasGameCoreLock                = 6;   // bool ()
inline constexpr std::size_t kReleaseLock                    = 7;
inline constexpr std::size_t kAcquireLock                    = 8;
inline constexpr std::size_t kTryGameCoreLock                = 9;   // bool ()
inline constexpr std::size_t kIsCurrentThread                = 10;
inline constexpr std::size_t kIsExecuting                    = 11;
inline constexpr std::size_t kIsMainThread                   = 12;  // MUST return false on sim thread (pathfinder guard)
inline constexpr std::size_t kRequestTurnUnready             = 13;  // bool (playerId, subType)
inline constexpr std::size_t kSendMessage                    = 14;  // void (const MemoryStreamHeader*) — MemoryOStream& overload (MSVC order: 14 before 15)
inline constexpr std::size_t kSendMessageById                = 15;  // void (uint32_t) — retail EXE no-op stub (0x974560); MSVC overload after slot 14
inline constexpr std::size_t kSendMessageToLocal             = 16;  // void (const MemoryStreamHeader*) — MemoryOStream& overload (MSVC order: 16 before 17)
inline constexpr std::size_t kSendMessageToLocalById         = 17;  // void (uint32_t) — retail EXE no-op stub (0x974560); MSVC overload after slot 16
inline constexpr std::size_t kRegisterEvent                  = 18;  // void (uint32_t)
inline constexpr std::size_t kRegisterEventParameter         = 19;  // void (uint32_t, uint32_t, uint32_t)
inline constexpr std::size_t kSendEvent                      = 20;  // void (uint32_t eventId, const TypedVariantMap&) — MSVC overload before slot 21
inline constexpr std::size_t kSendEventStream                = 21;  // void (uint32_t, OStream&) — retail EXE no-op stub (0x974560); MSVC overload after slot 20
inline constexpr std::size_t kSendCacheUpdate1               = 22;  // void (uint32_t id, uint64_t cacheEventStreamId) — 3-arg overload (MSVC order: 22 before 23)
inline constexpr std::size_t kSendCacheUpdate2               = 23;  // void (uint32_t, uint32_t, uint64_t cacheEventStreamId) — 4-arg overload (MSVC order: 23 after 22)
inline constexpr std::size_t kSendStatus                     = 24;
inline constexpr std::size_t kSendNotification               = 25;
inline constexpr std::size_t kGetNetworkLocalPlayerId        = 26;  // int32_t () -> PlayerTypes
inline constexpr std::size_t kGetPathList                    = 27;  // void (const char*, Vector<Path>&)
inline constexpr std::size_t kGetFolder                      = 28;
inline constexpr std::size_t kBeginReportingBlock            = 29;
inline constexpr std::size_t kEndReportingBlock              = 30;
inline constexpr std::size_t kGetPlayerColorTypeHash         = 31;  // uint32_t (PlayerColorTypes)
inline constexpr std::size_t kGetTypeName                    = 32;
inline constexpr std::size_t kGetGameSyncManager             = 33;  // void* () const
inline constexpr std::size_t kGetAutoArchiveRegistry         = 34;
inline constexpr std::size_t kActionProcessed                = 35;
inline constexpr std::size_t kIsTurnUnreadyRequested         = 36;  // bool (int32_t playerId); DLL 0x5C882 passes PlayerTypes in edx, retail EXE 0x1C9660 ignores edx
inline constexpr std::size_t kIsRequestingPlayerReactivation = 36;  // alias for slot 36 (bool (PlayerTypes) const)
inline constexpr std::size_t kSetConfiguration               = 37;  // void (const TypedVariantMap&)
inline constexpr std::size_t kSendConfigurationEvent         = 38;  // void (uint32_t, const TypedVariantVectorMap&, const TypedVariantMap&)
inline constexpr std::size_t kGetGameplayDbPath              = 39;  // const char* () -> Gameplay SQLite path
inline constexpr std::size_t kGetConfigurationDbPath         = 40;  // const char* () -> Configuration SQLite path
inline constexpr std::size_t kIsModPath                      = 41;
inline constexpr std::size_t kResolveModPath                 = 42;
inline constexpr std::size_t kGetOptions                     = 43;  // IOptions* (uint32_t optionsHash); IOptions slot [13] = GetValue (MSVC order: 43 before 44)
inline constexpr std::size_t kGetLocalOptions                = 44;  // IOptions* () — 0-arg overload (MSVC overload after slot 43)
inline constexpr std::size_t kGetCapabilityAllowance         = 45;
}  // namespace engine_utility_vtbl

// Platform::Job (2 slots)
namespace job_vtbl {
inline constexpr std::size_t kScalarDeletingDtor        = 0;
inline constexpr std::size_t kExecute                   = 1;   // void (uint32_t workerIndex)
}  // namespace job_vtbl

// ---------------------------------------------------------------------------
// Verified Engine & Host Enums
// ---------------------------------------------------------------------------

enum class ActionTypes : uint32_t {
    EndTurn                 = MakeHash("ACTION_ENDTURN"),                    // 0x2CC9A6B5u (751412917)
    UnreadyTurn             = MakeHash("ACTION_UNREADYTURN"),                // 0xBDAB643Du (3182126141)
    Retire                  = MakeHash("ACTION_RETIRE"),                     // 0xF14E497Eu (4048439678)
    GameUpdate              = MakeHash("ACTION_GAME_UPDATE"),                // 0xB186B9FBu
    GamePaused              = MakeHash("ACTION_GAME_PAUSED"),                // 0x6F12C218u
    PlayerConnect           = MakeHash("ACTION_PLAYER_CONNECT"),             // 0x23CABDA3u
    PlayerDisconnect        = MakeHash("ACTION_PLAYER_DISCONNECT"),          // 0x41E7A9A4u
    PlayerSwap              = MakeHash("ACTION_PLAYER_SWAP"),                // 0xDD63E281u
    PlayerModStatus         = MakeHash("ACTION_PLAYER_MOD_STATUS"),          // 0x81D781CAu
    PlayerSnapshotRequested = MakeHash("ACTION_PLAYER_SNAPSHOT_REQUESTED"),  // 0x79ABA4FEu
    PlayerSnapshotProcessed = MakeHash("ACTION_PLAYER_SNAPSHOT_PROCESSED"),  // 0xC602A4DAu
    HostMigrationStarted    = MakeHash("ACTION_HOST_MIGRATION_STARTED"),     // 0x54A274F6u
    HostMigrationFinished   = MakeHash("ACTION_HOST_MIGRATION_FINISHED"),    // 0x7D1B3C78u
    PlayByCloudYourTurn     = MakeHash("ACTION_PLAYBYCLOUD_YOURTURN"),       // 0x1EC6A3BFu
    PlayByCloudNewComplete  = MakeHash("ACTION_PLAYBYCLOUD_NEWCOMPLETE"),    // 0xC382D863u
    None                    = 0xFFFFFFFFu,
};

enum class SlotStatus : int32_t {
    Open              = 0,  // SS_OPEN
    Computer          = 1,  // SS_COMPUTER
    Closed            = 2,  // SS_CLOSED
    Taken             = 3,  // SS_TAKEN
    Observer          = 4,  // SS_OBSERVER
    CandidateComputer = 5,  // SS_CANDIDATE_COMPUTER
};

enum class DirectionTypes : int32_t {
    None      = -1,
    Northeast = 0,
    East      = 1,
    Southeast = 2,
    Southwest = 3,
    West      = 4,
    Northwest = 5,
    Count     = 6,
};

enum class FlowDirectionTypes : int32_t {
    None      = -1,
    North     = 0,
    Northeast = 1,
    Southeast = 2,
    South     = 3,
    Southwest = 4,
    Northwest = 5,
    Count     = 6,
};

enum class TurnPhaseTypes : uint32_t {
    Simultaneous = MakeHash("TURNPHASE_SIMULTANEOUS"),  // 0x9AABB6BFu
    SinglePlayer = MakeHash("TURNPHASE_SINGLEPLAYER"),  // 0x2A45183Du
    None         = 0xFFFFFFFFu,
};

enum class VariantValueType : uint16_t {
    None                  = 0u,
    Bool                  = 1u,
    Int32                 = kTypedVariantTypeInt32,   // 2u
    UInt32                = kTypedVariantTypeUInt32,  // 3u
    Float                 = 4u,
    Char8                 = 5u,
    Char16                = 6u,
    Guid                  = 7u,
    VariantMap            = 8u,
    VariantVector         = 9u,
    TypedVariantMap       = 10u,
    TypedVariantVector    = 11u,
    Coord2DInt16          = 12u,
    Coord2DInt32          = 13u,
    Coord2DFloat          = 14u,
    Coord3DInt16          = 15u,
    Coord3DInt32          = 16u,
    Coord3DFloat          = 17u,
    PairInt16             = 18u,
    PairInt32             = 19u,
    Int64                 = 20u,
    UInt64                = 21u,
    TypedVariantVectorMap = 22u,
    DDSImage              = 23u,
    ZLibDDSImage          = 24u,
};

enum class EndTurnBlockingTypes : uint32_t {
    None                      = 0u,
    Units                     = MakeHash("ENDTURN_BLOCKING_UNITS"),                   // 0x0169297Fu
    Production                = MakeHash("ENDTURN_BLOCKING_PRODUCTION"),              // 0xE162694Fu
    Research                  = MakeHash("ENDTURN_BLOCKING_RESEARCH"),                // 0xEEF11BF9u
    Civic                     = MakeHash("ENDTURN_BLOCKING_CIVIC"),                   // 0x86BFEBD1u
    FillCivicSlot             = MakeHash("ENDTURN_BLOCKING_FILL_CIVIC_SLOT"),         // 0xA0064EEAu
    Pantheon                  = MakeHash("ENDTURN_BLOCKING_PANTHEON"),                // 0x9BE487A6u
    Religion                  = MakeHash("ENDTURN_BLOCKING_RELIGION"),                // 0xA94FBFC2u
    Belief                    = MakeHash("ENDTURN_BLOCKING_BELIEF"),                  // 0x09BF97D5u
    GovernorAppointment       = MakeHash("ENDTURN_BLOCKING_GOVERNOR_APPOINTMENT"),    // 0x37ACD856u
    GovernorPromotion         = MakeHash("ENDTURN_BLOCKING_GOVERNOR_PROMOTION"),      // 0x764AF0DCu
    WorldCongressSession      = MakeHash("ENDTURN_BLOCKING_WORLD_CONGRESS_SESSION"),  // 0xB8251565u
    ConsiderRazeCity          = MakeHash("ENDTURN_BLOCKING_CONSIDER_RAZE_CITY"),      // 0xF510DDC3u
    Artifact                  = MakeHash("ENDTURN_BLOCKING_ARTIFACT"), // 0xF1FF2B17u
    CityRangeAttack           = MakeHash("ENDTURN_BLOCKING_CITY_RANGE_ATTACK"), // 0x062A2365u
    ClaimGreatPerson          = MakeHash("ENDTURN_BLOCKING_CLAIM_GREAT_PERSON"), // 0xC44C30AEu
    CommemorationAvailable    = MakeHash("ENDTURN_BLOCKING_COMMEMORATION_AVAILABLE"), // 0x31782EA7u
    ConsiderDisloyalCity      = MakeHash("ENDTURN_BLOCKING_CONSIDER_DISLOYAL_CITY"), // 0xDB118DC0u
    ConsiderGovernmentChange  = MakeHash("ENDTURN_BLOCKING_CONSIDER_GOVERNMENT_CHANGE"), // 0x57BCFE42u
    DistrictRangeAttack       = MakeHash("ENDTURN_BLOCKING_DISTRICT_RANGE_ATTACK"), // 0xFB6F82A8u
    EmergencyNeedsAttention   = MakeHash("ENDTURN_BLOCKING_EMERGENCY_NEEDS_ATTENTION"), // 0x7014723Au
    GiveInfluenceToken        = MakeHash("ENDTURN_BLOCKING_GIVE_INFLUENCE_TOKEN"), // 0xF7228303u
    GovernorIdle              = MakeHash("ENDTURN_BLOCKING_GOVERNOR_IDLE"), // 0x2E8DBA23u
    GovernorOpportunity       = MakeHash("ENDTURN_BLOCKING_GOVERNOR_OPPORTUNITY"), // 0x4A1DE3C5u
    SpyChooseDragnetPriority  = MakeHash("ENDTURN_BLOCKING_SPY_CHOOSE_DRAGNET_PRIORITY"), // 0x7A1A0383u
    SpyChooseEscapeRoute      = MakeHash("ENDTURN_BLOCKING_SPY_CHOOSE_ESCAPE_ROUTE"), // 0x52971241u
    StackedUnits              = MakeHash("ENDTURN_BLOCKING_STACKED_UNITS"), // 0xE78AAF89u
    UnitNeedsOrders           = MakeHash("ENDTURN_BLOCKING_UNIT_NEEDS_ORDERS"), // 0x24BD94C9u
    UnitPromotion             = MakeHash("ENDTURN_BLOCKING_UNIT_PROMOTION"), // 0x65BB38F4u
    WorldCongressLook         = MakeHash("ENDTURN_BLOCKING_WORLD_CONGRESS_LOOK"), // 0x672ED501u
    WorldCongressResults      = MakeHash("ENDTURN_BLOCKING_WORLD_CONGRESS_RESULTS"), // 0xF7C224A5u
};

}  // namespace civ6_xp2_abi::host
