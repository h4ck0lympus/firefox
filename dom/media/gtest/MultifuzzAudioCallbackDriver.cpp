/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <cstdint>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <istream>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef XP_UNIX
#  include <sys/socket.h>
#  include <sys/un.h>
#  include <unistd.h>
#endif

#include "CubebUtils.h"
#include "GraphDriver.h"
#include "MockCubeb.h"
#include "MockGraphInterface.h"
#include "gtest/gtest.h"
#include "mozilla/Maybe.h"
#include "mozilla/SyncRunnable.h"
#include "mozilla/Types.h"
#include "nsThreadUtils.h"

namespace mozilla {

struct MultifuzzCAction {
  uint32_t opcode;
  uint32_t thread_id;
  uint32_t action_index;
  uint64_t object;
  uint64_t arg0;
  uint64_t arg1;
  uint64_t arg2;
  uint64_t arg3;
  uint32_t flags;
};

// Cross-process feedback shared with the Rust fuzzer over the persistent
// runner protocol. The map is a contention-aware interleaving signal: each
// executed action bumps a cell hashed from (opcode, concurrently-active action
// count, elapsed-time bucket), mirroring the in-process interaction map the
// Rust engine builds for its model harnesses. Cells are atomic because worker
// threads update them concurrently; relaxed ordering keeps TSan from flagging
// the feedback map itself as a race.
constexpr size_t kMultifuzzFeedbackSize = 8192;
static std::array<std::atomic<uint8_t>, kMultifuzzFeedbackSize> gMultifuzzFeedback;
static std::atomic<uint32_t> gMultifuzzRaceCount{0};
static std::atomic<uint32_t> gMultifuzzActiveActions{0};
static std::atomic<uint64_t> gMultifuzzProgramStartNs{0};

// Keep a TSan build reporting-but-not-aborting so the persistent runner can
// turn each report into a status code and keep serving. die_after_fork=0 guards
// the worker threads the runner spawns. On an opt build this is a harmless
// unused export. If the hosting Firefox TSan build already defines its own
// __tsan_default_options, drop this definition to avoid a duplicate symbol.
extern "C" MOZ_EXPORT const char* __tsan_default_options() {
  return "halt_on_error=0:die_after_fork=0";
}

// Set by the TSan runtime when a data race is reported while a Firefox TSan
// build hosts this runner. On an opt build it is simply never called, so the
// runner still works as a no-race smoke harness.
extern "C" MOZ_EXPORT void __tsan_on_report(void*) {
  gMultifuzzRaceCount.fetch_add(1, std::memory_order_relaxed);
}

static uint64_t MultifuzzNowNs() {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

static void MultifuzzResetFeedback() {
  for (auto& cell : gMultifuzzFeedback) {
    cell.store(0, std::memory_order_relaxed);
  }
  gMultifuzzActiveActions.store(0, std::memory_order_relaxed);
  gMultifuzzProgramStartNs.store(MultifuzzNowNs(), std::memory_order_relaxed);
}

// Plumbing-validation only: a deterministic data race TSan must report. Reached
// solely via opcode 200 sent directly over the runner protocol (it is NOT a
// grammar action), so on a TSan build it proves the
// __tsan_on_report -> status=2 -> tsan_race/ path end to end. On an opt build it
// runs cleanly and reports nothing.
static int gMultifuzzRaceVictim = 0;

static void MultifuzzForceRace() {
  gMultifuzzRaceVictim = 0;
  std::thread writer([] {
    for (int i = 0; i < 100000; ++i) {
      gMultifuzzRaceVictim += 1;
      if ((i & 0x3ff) == 0) {
        std::this_thread::yield();
      }
    }
  });
  std::thread racer([] {
    for (int i = 0; i < 100000; ++i) {
      gMultifuzzRaceVictim -= 1;
      if ((i & 0x3ff) == 0) {
        std::this_thread::yield();
      }
    }
  });
  writer.join();
  racer.join();
}

static void MultifuzzRecordAction(uint32_t aOpcode, uint32_t aActiveActions) {
  const uint64_t start =
      gMultifuzzProgramStartNs.load(std::memory_order_relaxed);
  const uint64_t elapsedUs = (MultifuzzNowNs() - start) / 1000;
  const uint32_t timeBucket =
      elapsedUs ? std::min<uint32_t>(63 - __builtin_clzll(elapsedUs), 15) : 0;
  uint64_t h = (static_cast<uint64_t>(aOpcode) << 1) ^
               (static_cast<uint64_t>(aActiveActions) << 8) ^
               (static_cast<uint64_t>(timeBucket) << 16);
  h ^= h >> 33;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33;
  const size_t idx = static_cast<size_t>(h % kMultifuzzFeedbackSize);
  uint8_t prev = gMultifuzzFeedback[idx].load(std::memory_order_relaxed);
  if (prev < 255) {
    gMultifuzzFeedback[idx].store(prev + 1, std::memory_order_relaxed);
  }
}

class MultifuzzAudioContext final {
 public:
  MultifuzzAudioContext()
      : mCubeb(MakeRefPtr<MockCubeb>(MockCubeb::RunningMode::Manual)),
        mGraph(MakeRefPtr<MockGraphInterface>(44100)) {
    CubebUtils::ForceSetCubebContext(mCubeb->AsCubebContext());
    mStreamInitListener = mCubeb->StreamInitEvent().Connect(
        NS_GetCurrentThread(), [this](RefPtr<SmartMockCubebStream> aStream) {
          std::lock_guard lock(mMutex);
          mStream = std::move(aStream);
          ++mStreamsInitialized;
        });
    mStreamDestroyListener = mCubeb->StreamDestroyEvent().Connect(
        NS_GetCurrentThread(), [this](RefPtr<SmartMockCubebStream> aStream) {
          std::lock_guard lock(mMutex);
          if (mStream == aStream) {
            mStream = nullptr;
          }
          ++mStreamsDestroyed;
        });
  }

  ~MultifuzzAudioContext() { Teardown(); }

  int Execute(const MultifuzzCAction& aAction) {
    switch (aAction.opcode) {
      case 1:
        return CreateDriver(aAction);
      case 2:
        return SetCurrentDriver(aAction.object);
      case 3:
        // A driver may only be started after it has been made the graph's
        // current driver; starting an un-current driver drives the mock graph
        // into an inconsistent state.
        if (aAction.object == 0 || CurrentDriverId() != aAction.object) {
          return 1;
        }
        return WithDriver(aAction.object, [this, id = aAction.object](
                                              AudioCallbackDriver* aDriver) {
          aDriver->Start();
          SetStartedDriverId(id);
          return 0;
        });
      case 4:
        ClearDriverState(aAction.object);
        return WithDriver(aAction.object, [](AudioCallbackDriver* aDriver) {
          aDriver->Shutdown();
          return 0;
        });
      case 5:
        ClearDriverState(aAction.object);
        return DropDriver(aAction.object);
      case 6:
        // No stream can appear until a driver has been started.
        if (StartedDriverId() == 0) {
          return 1;
        }
        return WaitStreamInit(aAction.arg0);
      case 7:
        if (StartedDriverId() == 0) {
          return 1;
        }
        return ManualDataCallback(aAction.arg0);
      case 8:
        if (StartedDriverId() == 0) {
          return 1;
        }
        return WithStream([](SmartMockCubebStream* aStream) {
          aStream->NotifyDeviceChangedNow();
          return 0;
        });
      case 9:
        if (StartedDriverId() == 0) {
          return 1;
        }
        return WithStream([](SmartMockCubebStream* aStream) {
          aStream->ForceError();
          return 0;
        });
      case 10:
        // Switching requires a running driver to switch away from, and a valid
        // target that has been created.
        if (StartedDriverId() == 0 || aAction.arg1 == 0) {
          return 1;
        }
        return SwitchTo(aAction.arg1);
      case 11:
        mGraph->StopIterating();
        return 0;
      case 12:
        return WithDriver(aAction.object, [](AudioCallbackDriver* aDriver) {
          aDriver->EnsureNextIteration();
          return 0;
        });
      case 13:
        return RequestInputProcessing(aAction);
      case 14:
        DrainMainThreadEvents(aAction.arg0);
        return 0;
      case 15:
        SyncCubebThread();
        return 0;
      case 16:
        std::this_thread::yield();
        return 0;
      case 17:
        std::this_thread::sleep_for(std::chrono::microseconds(aAction.arg0));
        return 0;
      case 200:
        // Validation-only intentional race (see MultifuzzForceRace).
        MultifuzzForceRace();
        return 0;
      case 255:
        Teardown();
        return 0;
      default:
        return 1;
    }
  }

 private:
  int CreateDriver(const MultifuzzCAction& aAction) {
    const TrackRate rate =
        aAction.arg0 ? static_cast<TrackRate>(aAction.arg0) : 44100;
    const uint32_t outputChannels =
        aAction.arg1 ? static_cast<uint32_t>(aAction.arg1) : 2;
    const uint32_t inputChannels = static_cast<uint32_t>(aAction.arg2);
    const AudioInputType inputType =
        aAction.arg3 ? AudioInputType::Voice : AudioInputType::Unknown;
    auto driver = MakeRefPtr<AudioCallbackDriver>(
        mGraph, nullptr, rate, outputChannels, inputChannels, nullptr,
        inputChannels ? reinterpret_cast<void*>(1) : nullptr, inputType,
        Some<AudioInputProcessingParamsRequest>(
            {0, static_cast<cubeb_input_processing_params>(aAction.flags)}));
    std::lock_guard lock(mMutex);
    mDrivers[aAction.object] = std::move(driver);
    return 0;
  }

  int SetCurrentDriver(uint64_t aId) {
    RefPtr<AudioCallbackDriver> driver = GetDriver(aId);
    if (!driver) {
      return 1;
    }
    mGraph->SetCurrentDriver(driver);
    std::lock_guard lock(mMutex);
    mCurrentDriverId = aId;
    return 0;
  }

  int DropDriver(uint64_t aId) {
    std::lock_guard lock(mMutex);
    mDrivers.erase(aId);
    return 0;
  }

  int SwitchTo(uint64_t aTo) {
    RefPtr<AudioCallbackDriver> driver = GetDriver(aTo);
    if (!driver) {
      return 1;
    }
    mGraph->SwitchTo(driver);
    std::lock_guard lock(mMutex);
    mCurrentDriverId = aTo;
    mStartedDriverId = aTo;
    return 0;
  }

  uint64_t CurrentDriverId() {
    std::lock_guard lock(mMutex);
    return mCurrentDriverId;
  }

  uint64_t StartedDriverId() {
    std::lock_guard lock(mMutex);
    return mStartedDriverId;
  }

  void SetStartedDriverId(uint64_t aId) {
    std::lock_guard lock(mMutex);
    mStartedDriverId = aId;
  }

  void ClearDriverState(uint64_t aId) {
    std::lock_guard lock(mMutex);
    if (mCurrentDriverId == aId) {
      mCurrentDriverId = 0;
    }
    if (mStartedDriverId == aId) {
      mStartedDriverId = 0;
    }
  }

  int ManualDataCallback(uint64_t aFrames) {
    return WithStream([&](SmartMockCubebStream* aStream) {
      const long frames = static_cast<long>(std::min<uint64_t>(aFrames, 1920));
      auto result = aStream->ManualDataCallback(frames);
      return result == MockCubebStream::KeepProcessing::InvalidState ? 1 : 0;
    });
  }

  int WaitStreamInit(uint64_t aMaxEvents) {
    if (!NS_IsMainThread()) {
      return HasStream() ? 0 : 1;
    }

    const uint64_t maxEvents = aMaxEvents ? aMaxEvents : 100;
    for (uint64_t i = 0; i < maxEvents; ++i) {
      if (HasStream()) {
        return 0;
      }
      SyncCubebThread();
      if (NS_HasPendingEvents(nullptr)) {
        NS_ProcessNextEvent(nullptr, false);
      }
    }
    return HasStream() ? 0 : 1;
  }

  int RequestInputProcessing(const MultifuzzCAction& aAction) {
    return WithDriver(aAction.object, [&](AudioCallbackDriver* aDriver) {
      const auto params = static_cast<cubeb_input_processing_params>(
          aAction.arg2 ? aAction.arg2 : aAction.flags);
      aDriver->RequestInputProcessingParams(
          {static_cast<int>(aAction.arg1), params});
      return 0;
    });
  }

  void DrainMainThreadEvents(uint64_t aMaxEvents) {
    if (!NS_IsMainThread()) {
      return;
    }
    const uint64_t maxEvents = aMaxEvents ? aMaxEvents : 100;
    for (uint64_t i = 0; i < maxEvents; ++i) {
      if (!NS_HasPendingEvents(nullptr)) {
        break;
      }
      NS_ProcessNextEvent(nullptr, false);
    }
  }

  void SyncCubebThread() {
    nsCOMPtr<nsIEventTarget> cubebOpThread =
        CubebUtils::GetCubebOperationThread();
    if (!cubebOpThread) {
      return;
    }
    MOZ_ALWAYS_SUCCEEDS(SyncRunnable::DispatchToThread(
        cubebOpThread, NS_NewRunnableFunction(__func__, [] {})));
  }

  void Teardown() {
    if (mTornDown) {
      return;
    }
    mTornDown = true;

    nsTArray<RefPtr<AudioCallbackDriver>> drivers;
    {
      std::lock_guard lock(mMutex);
      for (const auto& entry : mDrivers) {
        drivers.AppendElement(entry.second);
      }
      mDrivers.clear();
    }
    mGraph->StopIterating();
    for (const auto& driver : drivers) {
      if (driver) {
        driver->Shutdown();
      }
    }
    for (uint64_t i = 0; i < 1000 && PendingStreamCount(); ++i) {
      SyncCubebThread();
      DrainMainThreadEvents(1);
    }
    DrainMainThreadEvents(1000);
    mStreamInitListener.Disconnect();
    mStreamDestroyListener.Disconnect();
    {
      std::lock_guard lock(mMutex);
      mStream = nullptr;
    }
  }

  RefPtr<AudioCallbackDriver> GetDriver(uint64_t aId) {
    std::lock_guard lock(mMutex);
    auto found = mDrivers.find(aId);
    if (found == mDrivers.end()) {
      return nullptr;
    }
    return found->second;
  }

  bool HasStream() {
    std::lock_guard lock(mMutex);
    return !!mStream;
  }

  uint32_t PendingStreamCount() {
    std::lock_guard lock(mMutex);
    return mStreamsInitialized - mStreamsDestroyed;
  }

  template <typename F>
  int WithDriver(uint64_t aId, F&& aFn) {
    RefPtr<AudioCallbackDriver> driver = GetDriver(aId);
    if (!driver) {
      return 1;
    }
    return aFn(driver.get());
  }

  template <typename F>
  int WithStream(F&& aFn) {
    RefPtr<SmartMockCubebStream> stream;
    {
      std::lock_guard lock(mMutex);
      stream = mStream;
    }
    if (!stream) {
      DrainMainThreadEvents(100);
      std::lock_guard lock(mMutex);
      stream = mStream;
    }
    if (!stream) {
      return 1;
    }
    return aFn(stream.get());
  }

  std::mutex mMutex;
  RefPtr<MockCubeb> mCubeb;
  RefPtr<MockGraphInterface> mGraph;
  RefPtr<SmartMockCubebStream> mStream;
  MediaEventListener mStreamInitListener;
  MediaEventListener mStreamDestroyListener;
  uint32_t mStreamsInitialized = 0;
  uint32_t mStreamsDestroyed = 0;
  bool mTornDown = false;
  // Lifecycle gate state (guarded by mMutex): the driver currently set on the
  // graph, and the driver that has been started. Used to reject out-of-order
  // operations that would otherwise drive the mock graph into a crash.
  uint64_t mCurrentDriverId = 0;
  uint64_t mStartedDriverId = 0;
  std::unordered_map<uint64_t, RefPtr<AudioCallbackDriver>> mDrivers;
};

struct MultifuzzThreadProgram {
  uint64_t mSpawnTimeUs = 0;
  std::vector<MultifuzzCAction> mActions;
};

static MultifuzzCAction Action(uint32_t aThreadId, uint32_t aActionIndex,
                               uint32_t aOpcode, uint64_t aObject = 0,
                               uint64_t aArg0 = 0, uint64_t aArg1 = 0,
                               uint64_t aArg2 = 0, uint64_t aArg3 = 0,
                               uint32_t aFlags = 0) {
  return {aOpcode, aThreadId, aActionIndex, aObject, aArg0,
          aArg1,  aArg2,     aArg3,        aFlags};
}

static void ExecuteThreadProgram(MultifuzzAudioContext& aContext,
                                 const MultifuzzThreadProgram& aProgram,
                                 std::atomic<bool>& aFailed) {
  if (aProgram.mSpawnTimeUs) {
    std::this_thread::sleep_for(
        std::chrono::microseconds(aProgram.mSpawnTimeUs));
  }
  for (const MultifuzzCAction& action : aProgram.mActions) {
    if (aFailed) {
      return;
    }
    const uint32_t active =
        gMultifuzzActiveActions.fetch_add(1, std::memory_order_relaxed) + 1;
    MultifuzzRecordAction(action.opcode, active);
    const int status = aContext.Execute(action);
    gMultifuzzActiveActions.fetch_sub(1, std::memory_order_relaxed);
    if (status != 0) {
      fprintf(stderr, "multifuzz action failed: thread=%u action=%u opcode=%u\n",
              action.thread_id, action.action_index, action.opcode);
      aFailed = true;
      return;
    }
  }
}

static bool ExecuteProgram(
    const std::vector<MultifuzzThreadProgram>& aProgram) {
  MultifuzzResetFeedback();
  MultifuzzAudioContext context;
  std::atomic<bool> failed = false;
  std::vector<std::thread> threads;

  for (uint32_t threadIndex = 1; threadIndex < aProgram.size();
       ++threadIndex) {
    threads.emplace_back([&, threadIndex] {
      ExecuteThreadProgram(context, aProgram[threadIndex], failed);
    });
  }

  if (!aProgram.empty()) {
    ExecuteThreadProgram(context, aProgram[0], failed);
  }

  for (auto& thread : threads) {
    thread.join();
  }
  context.Execute(Action(0, 0, 255));
  return !failed;
}

static bool ParseProgramStream(
    std::istream& aInput, std::vector<MultifuzzThreadProgram>& aProgram) {
  std::string line;
  size_t lineNo = 0;
  while (std::getline(aInput, line)) {
    ++lineNo;
    if (line.empty() || line[0] == '#') {
      continue;
    }

    uint32_t threadId = 0;
    uint64_t spawnTimeUs = 0;
    uint32_t actionIndex = 0;
    MultifuzzCAction action{};
    std::istringstream stream(line);
    stream >> threadId >> spawnTimeUs >> actionIndex >> action.opcode >>
        action.object >> action.arg0 >> action.arg1 >> action.arg2 >>
        action.arg3 >> action.flags;
    if (!stream || threadId > 63) {
      fprintf(stderr, "invalid multifuzz script line %zu: %s\n", lineNo,
              line.c_str());
      return false;
    }

    if (aProgram.size() <= threadId) {
      aProgram.resize(threadId + 1);
    }
    aProgram[threadId].mSpawnTimeUs = spawnTimeUs;
    action.thread_id = threadId;
    action.action_index = actionIndex;
    aProgram[threadId].mActions.push_back(action);
  }
  return true;
}

static bool LoadScript(const char* aPath,
                       std::vector<MultifuzzThreadProgram>& aProgram) {
  std::ifstream input(aPath);
  if (!input.is_open()) {
    fprintf(stderr, "failed to open multifuzz script: %s\n", aPath);
    return false;
  }
  return ParseProgramStream(input, aProgram);
}

TEST(MultifuzzAudioCallbackDriver, BuiltInSeeds) MOZ_CAN_RUN_SCRIPT_BOUNDARY {
  const std::vector<std::vector<MultifuzzThreadProgram>> seeds = {
      {{{0,
         {Action(0, 0, 1, 1, 44100, 2, 0, 0, 0),
          Action(0, 1, 2, 1),
          Action(0, 2, 3, 1),
          Action(0, 3, 17, 0, 50),
          Action(0, 4, 4, 1),
          Action(0, 5, 14, 0, 100)}}}},
      {{{0,
         {Action(0, 0, 1, 2, 48000, 2, 1, 1, 0),
          Action(0, 1, 2, 2),
          Action(0, 2, 3, 2),
          Action(0, 3, 6, 0, 100),
          Action(0, 4, 7, 0, 0),
          Action(0, 5, 8),
          Action(0, 6, 7, 0, 1337),
          Action(0, 7, 7, 0, 0),
          Action(0, 8, 4, 2)}},
        {3,
         {Action(1, 0, 12, 2),
          Action(1, 1, 13, 2, 0, 99, 1),
          Action(1, 2, 14, 0, 100)}}}},
      {{{0,
         {Action(0, 0, 1, 3, 48000, 2, 1, 1, 0),
          Action(0, 1, 1, 4, 48000, 2, 1, 1, 0),
          Action(0, 2, 2, 3),
          Action(0, 3, 3, 3),
          Action(0, 4, 6, 0, 100),
          Action(0, 5, 7, 0, 0),
          Action(0, 6, 10, 0, 3, 4),
          Action(0, 7, 8),
          Action(0, 8, 7, 0, 0),
          Action(0, 9, 11),
          Action(0, 10, 4, 4)}}}},
      {{{0,
         {Action(0, 0, 1, 5, 44100, 2, 1, 1, 0),
          Action(0, 1, 2, 5),
          Action(0, 2, 3, 5),
          Action(0, 3, 6, 0, 100),
          Action(0, 4, 7, 0, 0),
          Action(0, 5, 13, 5, 0, 101, 4),
          Action(0, 6, 13, 5, 0, 102, 1),
          Action(0, 7, 13, 5, 0, 103, 15),
          Action(0, 8, 4, 5)}}}},
  };

  for (const auto& seed : seeds) {
    EXPECT_TRUE(ExecuteProgram(seed));
  }
}

TEST(MultifuzzAudioCallbackDriver, ScriptReplay) MOZ_CAN_RUN_SCRIPT_BOUNDARY {
  const char* path = std::getenv("MOZ_MULTIFUZZ_AUDIO_REPLAY");
  if (!path || !path[0]) {
    GTEST_SKIP() << "MOZ_MULTIFUZZ_AUDIO_REPLAY is not set";
  }

  std::vector<MultifuzzThreadProgram> program;
  ASSERT_TRUE(LoadScript(path, program));
  EXPECT_TRUE(ExecuteProgram(program));
}

#ifdef XP_UNIX
// Persistent runner protocol (length-prefixed binary frames over a Unix socket).
// Request:  [u32 magic=MFZ1][u32 len]; len==0xFFFFFFFF means shutdown,
//           otherwise len bytes of action-script text (LoadScript format).
// Response: [u32 magic=MFZR][u32 status][u32 map_len][map_len feedback bytes].
//           status: 0 ok, 1 action-failed, 2 race-detected, 3 parse/internal.
static constexpr uint32_t kMultifuzzReqMagic = 0x4D465A31;
static constexpr uint32_t kMultifuzzRespMagic = 0x4D465A52;
static constexpr uint32_t kMultifuzzShutdown = 0xFFFFFFFF;

static bool MultifuzzReadFull(int aFd, void* aBuf, size_t aLen) {
  uint8_t* p = static_cast<uint8_t*>(aBuf);
  size_t got = 0;
  while (got < aLen) {
    ssize_t n = read(aFd, p + got, aLen - got);
    if (n == 0) {
      return false;
    }
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    got += static_cast<size_t>(n);
  }
  return true;
}

static bool MultifuzzWriteFull(int aFd, const void* aBuf, size_t aLen) {
  const uint8_t* p = static_cast<const uint8_t*>(aBuf);
  size_t sent = 0;
  while (sent < aLen) {
    ssize_t n = write(aFd, p + sent, aLen - sent);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      return false;
    }
    sent += static_cast<size_t>(n);
  }
  return true;
}

static int MultifuzzRunPersistentServer(const char* aSockPath) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    fprintf(stderr, "multifuzz: socket() failed\n");
    return 1;
  }
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, aSockPath, sizeof(addr.sun_path) - 1);
  if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    fprintf(stderr, "multifuzz: connect(%s) failed\n", aSockPath);
    close(fd);
    return 1;
  }

  for (;;) {
    uint32_t header[2] = {0, 0};
    if (!MultifuzzReadFull(fd, header, sizeof(header))) {
      break;
    }
    if (header[0] != kMultifuzzReqMagic) {
      fprintf(stderr, "multifuzz: bad request magic 0x%x\n", header[0]);
      break;
    }
    const uint32_t len = header[1];
    if (len == kMultifuzzShutdown) {
      break;
    }

    std::string buffer(len, '\0');
    if (len && !MultifuzzReadFull(fd, buffer.data(), len)) {
      break;
    }

    uint32_t status;
    std::vector<MultifuzzThreadProgram> program;
    std::istringstream stream(buffer);
    if (!ParseProgramStream(stream, program)) {
      MultifuzzResetFeedback();
      status = 3;
    } else {
      const uint32_t raceBefore =
          gMultifuzzRaceCount.load(std::memory_order_relaxed);
      const bool ok = ExecuteProgram(program);
      const uint32_t raceAfter =
          gMultifuzzRaceCount.load(std::memory_order_relaxed);
      status = (raceAfter != raceBefore) ? 2 : (ok ? 0 : 1);
    }

    std::array<uint8_t, kMultifuzzFeedbackSize> snapshot;
    for (size_t i = 0; i < kMultifuzzFeedbackSize; ++i) {
      snapshot[i] = gMultifuzzFeedback[i].load(std::memory_order_relaxed);
    }
    uint32_t response[3] = {kMultifuzzRespMagic, status,
                            static_cast<uint32_t>(kMultifuzzFeedbackSize)};
    if (!MultifuzzWriteFull(fd, response, sizeof(response))) {
      break;
    }
    if (!MultifuzzWriteFull(fd, snapshot.data(), snapshot.size())) {
      break;
    }
  }

  close(fd);
  return 0;
}
#endif  // XP_UNIX

TEST(MultifuzzAudioCallbackDriver, PersistentRunner)
MOZ_CAN_RUN_SCRIPT_BOUNDARY {
  const char* sock = std::getenv("MOZ_MULTIFUZZ_SOCKET");
  if (!sock || !sock[0]) {
    GTEST_SKIP() << "MOZ_MULTIFUZZ_SOCKET is not set";
  }
#ifdef XP_UNIX
  EXPECT_EQ(MultifuzzRunPersistentServer(sock), 0);
#else
  GTEST_SKIP() << "persistent runner requires a Unix socket";
#endif
}

}  // namespace mozilla

extern "C" MOZ_EXPORT void* multifuzz_audio_create() {
  return new mozilla::MultifuzzAudioContext();
}

extern "C" MOZ_EXPORT void multifuzz_audio_destroy(void* aContext) {
  delete static_cast<mozilla::MultifuzzAudioContext*>(aContext);
}

extern "C" MOZ_EXPORT int multifuzz_audio_execute(
    void* aContext, const mozilla::MultifuzzCAction* aAction) {
  if (!aContext || !aAction) {
    return 1;
  }
  return static_cast<mozilla::MultifuzzAudioContext*>(aContext)
      ->Execute(*aAction);
}
