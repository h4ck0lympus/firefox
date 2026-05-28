/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#include <cstdint>
#include <algorithm>
#include <mutex>
#include <unordered_map>

#include "CubebUtils.h"
#include "GraphDriver.h"
#include "MockCubeb.h"
#include "MockGraphInterface.h"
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
        return WithDriver(aAction.object, [](AudioCallbackDriver* aDriver) {
          aDriver->Start();
          return 0;
        });
      case 4:
        return WithDriver(aAction.object, [](AudioCallbackDriver* aDriver) {
          aDriver->Shutdown();
          return 0;
        });
      case 5:
        return DropDriver(aAction.object);
      case 6:
        DrainMainThreadEvents(aAction.arg0);
        return 0;
      case 7:
        return ManualDataCallback(aAction.arg0);
      case 8:
        return WithStream([](SmartMockCubebStream* aStream) {
          aStream->NotifyDeviceChangedNow();
          return 0;
        });
      case 9:
        return WithStream([](SmartMockCubebStream* aStream) {
          aStream->ForceError();
          return 0;
        });
      case 10:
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
    return 0;
  }

  int ManualDataCallback(uint64_t aFrames) {
    return WithStream([&](SmartMockCubebStream* aStream) {
      const long frames = static_cast<long>(std::min<uint64_t>(aFrames, 1920));
      auto result = aStream->ManualDataCallback(frames);
      return result == MockCubebStream::KeepProcessing::InvalidState ? 1 : 0;
    });
  }

  int RequestInputProcessing(const MultifuzzCAction& aAction) {
    return WithDriver(aAction.object, [&](AudioCallbackDriver* aDriver) {
      aDriver->RequestInputProcessingParams(
          {static_cast<int>(aAction.arg1),
           static_cast<cubeb_input_processing_params>(aAction.arg2)});
      return 0;
    });
  }

  void DrainMainThreadEvents(uint64_t aMaxEvents) {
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
    nsTArray<RefPtr<AudioCallbackDriver>> drivers;
    {
      std::lock_guard lock(mMutex);
      for (const auto& entry : mDrivers) {
        drivers.AppendElement(entry.second);
      }
      mDrivers.clear();
      mStream = nullptr;
    }
    for (const auto& driver : drivers) {
      if (driver) {
        driver->Shutdown();
      }
    }
    DrainMainThreadEvents(1000);
  }

  RefPtr<AudioCallbackDriver> GetDriver(uint64_t aId) {
    std::lock_guard lock(mMutex);
    auto found = mDrivers.find(aId);
    if (found == mDrivers.end()) {
      return nullptr;
    }
    return found->second;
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
  std::unordered_map<uint64_t, RefPtr<AudioCallbackDriver>> mDrivers;
};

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
