//
// ntid_sensor_goodixmoc.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_SENSOR_GOODIXMOC_HPP
#define NTID_SENSOR_GOODIXMOC_HPP

#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../ntid_sensor.hpp"
#include "../../transport/ntid_usb_iokit.hpp"
#include "goodixmoc_proto.hpp"

class NTIDGoodixMocSensor final : public INTIDSensorDriver {
public:
    static const NTIDSensorDescriptor &staticDescriptor();

    ~NTIDGoodixMocSensor() override;

    const NTIDSensorDescriptor &descriptor() const override { return staticDescriptor(); }
    bool probe(std::string *detailOut = nullptr) const override;
    bool open(const NTIDSensorInitOptions &options,
              const NTIDSensorCallbacks &callbacks,
              std::string *errorOut = nullptr) override;
    void close() override;
    bool isOpen() const override { return open_.load(); }

    std::string serialNumber() const override;
    std::string statusSummary() const override;
    bool startEnroll(uint64_t opId,
                     uint32_t uid,
                     const uint8_t identityUUID[16],
                     std::string *errorOut = nullptr) override;
    bool continueEnroll(uint64_t opId, std::string *errorOut = nullptr) override;
    bool startMatch(uint64_t opId,
                    const std::vector<NTIDIdentityBlob> &gallery,
                    bool extendEnroll,
                    bool allowAdaptiveUpdate,
                    std::string *errorOut = nullptr) override;
    bool startPresenceDetect(uint64_t opId, std::string *errorOut = nullptr) override;
    void cancelOperation(uint64_t opId) override;
    void onIdentityRemoved(uint32_t uid, const uint8_t uuid[16], const std::vector<uint8_t> &templateBlob) override;
    void prepareForSleep() override;
    void handleWake() override;
    bool probeHardwareSummary(std::string &summaryOut, std::string *errorOut = nullptr) const override;

private:
    enum class Mode : uint32_t { Idle = 0, Enroll = 1, Match = 2, Presence = 3 };

    struct GalleryEntry {
        uint32_t uid {0};
        uint8_t uuid[16] {};
        uint8_t templateID[goodixmoc::kTemplateIdSize] {};
    };

    struct PendingDelete {
        uint8_t templateID[goodixmoc::kTemplateIdSize] {};
        std::string userID;
    };

    bool sendCommand(uint8_t command,
                     uint8_t subcommand,
                     const uint8_t *payload,
                     size_t payloadLength,
                     uint32_t timeoutMs,
                     goodixmoc::Packet &responseOut,
                     bool *timedOut,
                     std::string *errorOut);
    bool readPacket(goodixmoc::Packet &packetOut,
                    uint32_t timeoutMs,
                    bool *timedOut,
                    std::string *errorOut);
    bool initializeSensor(std::string *errorOut);
    bool queryFingerList(std::vector<goodixmoc::SensorTemplate> &templatesOut, std::string *errorOut);
    bool setPowerButtonShield(bool enabled, std::string *errorOut);
    bool deleteTemplate(const PendingDelete &item, std::string *errorOut);
    bool runEnrollCycle(uint64_t opId);
    bool runMatchCycle(uint64_t opId, const std::vector<GalleryEntry> &gallery, bool extendEnroll);
    bool runPresenceCycle(uint64_t opId);
    bool isActive(uint64_t opId, Mode mode) const;
    void setIdle(uint64_t opId);
    void failEnroll(uint64_t opId, const std::string &reason);
    void workerLoop();
    void logMsg(const char *fmt, ...) const __attribute__((format(printf, 2, 3)));

    NTIDSensorInitOptions options_ {};
    NTIDSensorCallbacks callbacks_ {};
    NTIDUSBDevice usb_;
    uint16_t usbVendorID_ {goodixmoc::kVendorID};
    uint16_t usbProductID_ {goodixmoc::kProductID};
    uint8_t sequence_ {0};
    std::string firmwareVersion_;
    uint8_t maxTemplates_ {static_cast<uint8_t>(goodixmoc::kMaxTemplates)};

    mutable std::mutex stateMutex_;
    std::condition_variable stateCv_;
    std::thread worker_;
    std::atomic<bool> open_ {false};
    std::atomic<bool> stopping_ {false};
    std::atomic<bool> sleeping_ {false};
    Mode mode_ {Mode::Idle};
    uint64_t activeOpId_ {0};
    uint32_t enrollUID_ {0};
    uint8_t enrollUUID_[16] {};
    std::vector<GalleryEntry> gallery_;
    bool extendEnroll_ {false};
    std::vector<PendingDelete> pendingDeletes_;
    uint64_t workerEnrollOpId_ {0};
    uint8_t workerEnrollTemplateID_[goodixmoc::kTemplateIdSize] {};
    uint32_t enrollStage_ {0};
    bool powerButtonShieldOn_ {false};
};

#endif
