//
// ntid_sensor_goodixmoc.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_goodixmoc.hpp"

#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <stdio.h>
#include <string.h>
#include <utility>

namespace {

constexpr uint32_t kCommandTimeoutMs = 5000U;
constexpr uint32_t kFingerWaitTimeoutMs = 60000U;
constexpr uint32_t kEnrollSamples = 12U;
constexpr uint8_t kEnrollQualityThreshold = 0x0FU;
constexpr uint8_t kEnrollCoverageThreshold = 0x41U;
constexpr uint8_t kEnrollOverlapThreshold = 0x50U;
constexpr uint8_t kEnrollImageThreshold = 0x64U;
constexpr size_t kTemplateBlobLength = 4U + 16U + goodixmoc::kTemplateIdSize;
constexpr uint8_t kTemplateBlobMagic[4] {'G', 'X', 'M', '1'};
constexpr char kOwnedUserIDPrefix[] = "ntid-";

bool failWith(std::string *errorOut, const std::string &message) {
    if (errorOut)
        *errorOut = message;
    return false;
}
std::string bytesToHex(const uint8_t *data, size_t length) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string output;
    output.reserve(length * 2U);
    for (size_t i = 0; i < length; i++) {
        output.push_back(kHex[data[i] >> 4]);
        output.push_back(kHex[data[i] & 0x0FU]);
    }
    return output;
}

int hexNibble(uint8_t ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}

std::string userIDForUUID(const uint8_t uuid[16]) {
    return std::string(kOwnedUserIDPrefix) + bytesToHex(uuid, 16U);
}

bool uuidFromUserID(const std::vector<uint8_t> &userID, uint8_t uuidOut[16]) {
    constexpr size_t kOwnedUserIDLength = sizeof(kOwnedUserIDPrefix) - 1U + 32U;
    if (userID.size() != kOwnedUserIDLength ||
        memcmp(userID.data(), kOwnedUserIDPrefix, sizeof(kOwnedUserIDPrefix) - 1U) != 0)
        return false;
    const uint8_t *hex = userID.data() + sizeof(kOwnedUserIDPrefix) - 1U;
    for (size_t i = 0; i < 16U; i++) {
        const int hi = hexNibble(hex[i * 2U]);
        const int lo = hexNibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0)
            return false;
        uuidOut[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool decodeTemplateBlob(const std::vector<uint8_t> &blob, uint8_t uuidOut[16], uint8_t templateIDOut[32]) {
    if (blob.size() != kTemplateBlobLength || memcmp(blob.data(), kTemplateBlobMagic, sizeof(kTemplateBlobMagic)) != 0)
        return false;
    memcpy(uuidOut, blob.data() + 4U, 16U);
    memcpy(templateIDOut, blob.data() + 20U, goodixmoc::kTemplateIdSize);
    return true;
}

std::vector<uint8_t> encodeTemplateBlob(const uint8_t uuid[16], const uint8_t templateID[32]) {
    std::vector<uint8_t> blob(kTemplateBlobLength, 0);
    memcpy(blob.data(), kTemplateBlobMagic, sizeof(kTemplateBlobMagic));
    memcpy(blob.data() + 4U, uuid, 16U);
    memcpy(blob.data() + 20U, templateID, goodixmoc::kTemplateIdSize);
    return blob;
}

}

const NTIDSensorDescriptor &NTIDGoodixMocSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc {"goodixmoc",
                                             "Goodix MOC USB Fingerprint Sensor",
                                             "Goodix",
                                             {{goodixmoc::kVendorID, goodixmoc::kProductID}},
                                             kNTIDSensorCapMatchOnChip,
                                             kEnrollSamples,
                                             "GDXMOC00000000000001"};
    return kDesc;
}

NTIDGoodixMocSensor::~NTIDGoodixMocSensor() { close(); }

void NTIDGoodixMocSensor::logMsg(const char *fmt, ...) const {
    char buffer[384];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[goodixmoc] ") + buffer);
    else if (options_.verbose)
        fprintf(stderr, "[goodixmoc] %s\n", buffer);
}

bool NTIDGoodixMocSensor::probe(std::string *detailOut) const {
    const auto devices = NTIDUSBDevice::enumerateDevices(goodixmoc::kVendorID, goodixmoc::kProductID);
    if (devices.empty())
        return false;
    if (detailOut) {
        char buffer[160];
        snprintf(buffer,
                 sizeof(buffer),
                 "USB %04x:%04x @ 0x%08x%s%s",
                 devices[0].vendorID,
                 devices[0].productID,
                 devices[0].locationID,
                 devices[0].productName.empty() ? "" : " ",
                 devices[0].productName.c_str());
        *detailOut = buffer;
    }
    return true;
}

bool NTIDGoodixMocSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    std::string detail;
    if (!probe(&detail))
        return failWith(errorOut, "Goodix MOC sensor 27C6:63CC not detected");
    summaryOut = "goodixmoc " + detail;
    return true;
}

bool NTIDGoodixMocSensor::readPacket(goodixmoc::Packet &packetOut,
                                     uint32_t timeoutMs,
                                     bool *timedOut,
                                     std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    uint8_t buffer[16384];
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    size_t bytesRead = 0;
    for (;;) {
        const auto remaining = deadline - std::chrono::steady_clock::now();
        if (remaining <= std::chrono::steady_clock::duration::zero()) {
            if (timedOut)
                *timedOut = true;
            return false;
        }

        const auto remainingMs = std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count();
        const uint32_t readTimeoutMs = static_cast<uint32_t>(remainingMs > 0 ? remainingMs : 1);
        bool didTimeout = false;
        if (!usb_.bulkRead(buffer, sizeof(buffer), bytesRead, readTimeoutMs, &didTimeout, errorOut)) {
            if (didTimeout)
                logMsg("readPacket: timed out after %u ms", readTimeoutMs);
            else
                logMsg("readPacket: bulkRead failed: %s", errorOut ? errorOut->c_str() : "unknown error");
            if (timedOut)
                *timedOut = didTimeout;
            return false;
        }
        // Goodix may emit zero-length bulk packets before the actual response.
        if (bytesRead != 0) {
            if (options_.verbose)
                logMsg("readPacket: received %zu bytes", bytesRead);
            break;
        }
    }

    if (!goodixmoc::decodePacket(buffer, bytesRead, packetOut, errorOut))
        return false;
    return true;
}

bool NTIDGoodixMocSensor::sendCommand(uint8_t command,
                                      uint8_t subcommand,
                                      const uint8_t *payload,
                                      size_t payloadLength,
                                      uint32_t timeoutMs,
                                      goodixmoc::Packet &responseOut,
                                      bool *timedOut,
                                      std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    std::vector<uint8_t> request;
    if (!goodixmoc::encodePacket(command, subcommand, sequence_++, payload, payloadLength, request))
        return failWith(errorOut, "failed to encode Goodix MOC command");
    if (!usb_.bulkWrite(request.data(), request.size(), 1000U, errorOut))
        return false;

    goodixmoc::Packet acknowledgement;
    bool didTimeout = false;
    if (!readPacket(acknowledgement, 2000U, &didTimeout, errorOut)) {
        if (timedOut)
            *timedOut = didTimeout;
        if (didTimeout)
            return failWith(errorOut, "timed out waiting for Goodix MOC command acknowledgement");
        return false;
    }
    if (acknowledgement.command != goodixmoc::kResponseCommand ||
        acknowledgement.payload.size() < 2U ||
        acknowledgement.payload[1] != command)
        return failWith(errorOut, "unexpected Goodix MOC command acknowledgement");

    if (!readPacket(responseOut, timeoutMs, &didTimeout, errorOut)) {
        if (timedOut)
            *timedOut = didTimeout;
        if (didTimeout)
            return failWith(errorOut, "timed out waiting for Goodix MOC command response");
        return false;
    }
    if (responseOut.command != command || responseOut.subcommand != subcommand)
        return failWith(errorOut, "unexpected Goodix MOC command response");
    if (responseOut.payload.empty())
        return failWith(errorOut, "empty Goodix MOC command response");
    return true;
}

bool NTIDGoodixMocSensor::queryFingerList(std::vector<goodixmoc::SensorTemplate> &templatesOut,
                                         std::string *errorOut) {
    const uint8_t request[1] {0};
    goodixmoc::Packet response;
    if (!sendCommand(goodixmoc::kCmdGetFingerList,
                     0,
                     request,
                     sizeof(request),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     errorOut))
        return false;
    if (!goodixmoc::parseFingerList(response.payload.data(), response.payload.size(), templatesOut))
        return failWith(errorOut,
                        "sensor template list is unreadable; storage was left untouched to preserve Windows Hello");
    return true;
}

bool NTIDGoodixMocSensor::initializeSensor(std::string *errorOut) {
    const uint8_t request[1] {0};
    goodixmoc::Packet response;
    if (!sendCommand(goodixmoc::kCmdGetVersion,
                     0,
                     request,
                     sizeof(request),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     errorOut))
        return false;
    if (response.payload[0] != goodixmoc::kSuccess || response.payload.size() < 19U)
        return failWith(errorOut, "Goodix MOC firmware version query failed");

    const char *firmwareType = reinterpret_cast<const char *>(response.payload.data() + 3U);
    if (strncmp(firmwareType, "APP", 3U) != 0)
        return failWith(errorOut, "Goodix MOC sensor is not running application firmware");
    const char *firmware = reinterpret_cast<const char *>(response.payload.data() + 11U);
    size_t firmwareLength = 8U;
    while (firmwareLength > 0 &&
           (firmware[firmwareLength - 1U] == '\0' || firmware[firmwareLength - 1U] == ' '))
        firmwareLength--;
    firmwareVersion_.assign(firmware, firmwareLength);

    std::vector<uint8_t> config;
    if (!goodixmoc::buildSensorConfig(static_cast<uint8_t>(kEnrollSamples), config))
        return failWith(errorOut, "failed to prepare volatile Goodix MOC configuration");
    if (!sendCommand(goodixmoc::kCmdUpdateConfig,
                     goodixmoc::kCmdWriteConfigToFlash,
                     config.data(),
                     config.size(),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     errorOut))
        return false;
    if (response.payload[0] != goodixmoc::kSuccess)
        return failWith(errorOut, "Goodix MOC rejected volatile sensor configuration");
    maxTemplates_ = response.payload.size() >= 3U && response.payload[2] > 0U
                        ? std::min<uint8_t>(response.payload[2], static_cast<uint8_t>(goodixmoc::kMaxTemplates))
                        : static_cast<uint8_t>(goodixmoc::kMaxTemplates);

    std::vector<goodixmoc::SensorTemplate> templates;
    return queryFingerList(templates, errorOut);
}

bool NTIDGoodixMocSensor::open(const NTIDSensorInitOptions &options,
                               const NTIDSensorCallbacks &callbacks,
                               std::string *errorOut) {
    close();
    options_ = options;
    callbacks_ = callbacks;
    usbVendorID_ = options.matchedVendorID ? options.matchedVendorID : goodixmoc::kVendorID;
    usbProductID_ = options.matchedProductID ? options.matchedProductID : goodixmoc::kProductID;
    if (usbVendorID_ != goodixmoc::kVendorID || usbProductID_ != goodixmoc::kProductID)
        return failWith(errorOut, "Goodix MOC driver only supports USB device 27C6:63CC");
    if (!usb_.open(usbVendorID_,
                   usbProductID_,
                   goodixmoc::kUSBInterface,
                   goodixmoc::kEndpointOut,
                   goodixmoc::kEndpointIn,
                   errorOut))
        return false;

    sequence_ = 0;
    if (!initializeSensor(errorOut)) {
        usb_.close();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        mode_ = Mode::Idle;
        activeOpId_ = 0;
        enrollUID_ = 0;
        memset(enrollUUID_, 0, sizeof(enrollUUID_));
        gallery_.clear();
        extendEnroll_ = false;
        pendingDeletes_.clear();
        workerEnrollOpId_ = 0;
        enrollStage_ = 0;
    }
    stopping_.store(false);
    sleeping_.store(false);
    open_.store(true);
    worker_ = std::thread(&NTIDGoodixMocSensor::workerLoop, this);
    return true;
}

void NTIDGoodixMocSensor::close() {
    if (!open_.exchange(false)) {
        usb_.close();
        return;
    }
    stopping_.store(true);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        mode_ = Mode::Idle;
        activeOpId_ = 0;
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    usb_.close();
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        gallery_.clear();
        pendingDeletes_.clear();
    }
    firmwareVersion_.clear();
    workerEnrollOpId_ = 0;
    enrollStage_ = 0;
    powerButtonShieldOn_ = false;
}

std::string NTIDGoodixMocSensor::serialNumber() const {
    return staticDescriptor().serialFallback;
}

std::string NTIDGoodixMocSensor::statusSummary() const {
    if (!open_.load())
        return "goodixmoc:closed";
    return "goodixmoc:ready fw=" + firmwareVersion_ + " templates=match-on-chip";
}

bool NTIDGoodixMocSensor::startEnroll(uint64_t opId,
                                      uint32_t uid,
                                      const uint8_t identityUUID[16],
                                      std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix MOC sensor is not open");
    if (opId == 0 || !identityUUID)
        return failWith(errorOut, "invalid Goodix MOC enrollment request");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (mode_ != Mode::Idle)
            return failWith(errorOut, "Goodix MOC sensor is busy");
        mode_ = Mode::Enroll;
        activeOpId_ = opId;
        enrollUID_ = uid;
        memcpy(enrollUUID_, identityUUID, sizeof(enrollUUID_));
        workerEnrollOpId_ = 0;
        enrollStage_ = 0;
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGoodixMocSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix MOC sensor is not open");
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (mode_ != Mode::Enroll || activeOpId_ != opId)
        return false;
    return true;
}

bool NTIDGoodixMocSensor::startMatch(uint64_t opId,
                                     const std::vector<NTIDIdentityBlob> &gallery,
                                     bool extendEnroll,
                                     bool,
                                     std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix MOC sensor is not open");
    if (opId == 0)
        return failWith(errorOut, "invalid Goodix MOC match request");

    std::vector<GalleryEntry> decoded;
    decoded.reserve(gallery.size());
    for (const NTIDIdentityBlob &item : gallery) {
        GalleryEntry entry {};
        uint8_t blobUUID[16] {};
        if (!decodeTemplateBlob(item.data, blobUUID, entry.templateID) ||
            memcmp(blobUUID, item.uuid, sizeof(blobUUID)) != 0)
            continue;
        entry.uid = item.uid;
        memcpy(entry.uuid, item.uuid, sizeof(entry.uuid));
        decoded.push_back(entry);
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (mode_ != Mode::Idle)
            return failWith(errorOut, "Goodix MOC sensor is busy");
        mode_ = Mode::Match;
        activeOpId_ = opId;
        gallery_ = std::move(decoded);
        extendEnroll_ = extendEnroll;
    }
    stateCv_.notify_all();
    return true;
}

bool NTIDGoodixMocSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!open_.load())
        return failWith(errorOut, "Goodix MOC sensor is not open");
    if (opId == 0)
        return failWith(errorOut, "invalid Goodix MOC presence-detect request");
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (mode_ != Mode::Idle)
            return failWith(errorOut, "Goodix MOC sensor is busy");
        mode_ = Mode::Presence;
        activeOpId_ = opId;
    }
    stateCv_.notify_all();
    return true;
}

void NTIDGoodixMocSensor::cancelOperation(uint64_t opId) {
    if (!open_.load())
        return;
    bool cancelled = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (opId == 0 || activeOpId_ == opId) {
            mode_ = Mode::Idle;
            activeOpId_ = 0;
            gallery_.clear();
            cancelled = true;
        }
    }
    if (cancelled) {
        usb_.abortTransfers();
        stateCv_.notify_all();
    }
}

void NTIDGoodixMocSensor::onIdentityRemoved(uint32_t,
                                            const uint8_t uuid[16],
                                            const std::vector<uint8_t> &templateBlob) {
    if (!open_.load() || !uuid)
        return;
    PendingDelete item {};
    uint8_t blobUUID[16] {};
    if (!decodeTemplateBlob(templateBlob, blobUUID, item.templateID) ||
        memcmp(blobUUID, uuid, sizeof(blobUUID)) != 0)
        return;
    item.userID = userIDForUUID(uuid);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pendingDeletes_.push_back(std::move(item));
    }
    stateCv_.notify_all();
}

void NTIDGoodixMocSensor::prepareForSleep() {
    if (!open_.load())
        return;
    sleeping_.store(true);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        mode_ = Mode::Idle;
        activeOpId_ = 0;
        gallery_.clear();
    }
    usb_.abortTransfers();
    stateCv_.notify_all();
}

void NTIDGoodixMocSensor::handleWake() {
    if (!open_.load())
        return;
    sleeping_.store(false);
    stateCv_.notify_all();
}

bool NTIDGoodixMocSensor::setPowerButtonShield(bool enabled, std::string *errorOut) {
    if (powerButtonShieldOn_ == enabled)
        return true;
    goodixmoc::Packet response;
    if (!sendCommand(goodixmoc::kCmdPowerButtonShield,
                     enabled ? goodixmoc::kCmdShieldOn : goodixmoc::kCmdShieldOff,
                     nullptr,
                     0,
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     errorOut))
        return false;
    if (response.payload[0] != goodixmoc::kSuccess)
        return failWith(errorOut, "Goodix MOC power-button shield command failed");
    powerButtonShieldOn_ = enabled;
    return true;
}

bool NTIDGoodixMocSensor::deleteTemplate(const PendingDelete &item, std::string *errorOut) {
    std::vector<uint8_t> payload;
    if (!goodixmoc::encodeTemplateID(item.templateID,
                                    reinterpret_cast<const uint8_t *>(item.userID.data()),
                                    item.userID.size(),
                                    payload))
        return failWith(errorOut, "invalid NativeTouchID MOC template identifier");
    goodixmoc::Packet response;
    if (!sendCommand(goodixmoc::kCmdDeleteTemplate,
                     0,
                     payload.data(),
                     payload.size(),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     errorOut))
        return false;
    if (response.payload[0] != goodixmoc::kSuccess &&
        response.payload[0] != goodixmoc::kErrorFingerIDNotFound)
        return failWith(errorOut, "sensor refused to delete the NativeTouchID MOC template");
    return true;
}

bool NTIDGoodixMocSensor::isActive(uint64_t opId, Mode mode) const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    return !stopping_.load() && !sleeping_.load() && mode_ == mode && activeOpId_ == opId;
}

void NTIDGoodixMocSensor::setIdle(uint64_t opId) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (activeOpId_ == opId) {
        mode_ = Mode::Idle;
        activeOpId_ = 0;
        gallery_.clear();
    }
}

void NTIDGoodixMocSensor::failEnroll(uint64_t opId, const std::string &reason) {
    if (!isActive(opId, Mode::Enroll))
        return;
    std::string shieldError;
    (void)setPowerButtonShield(false, &shieldError);
    if (!shieldError.empty())
        logMsg("failed to release power-button shield: %s", shieldError.c_str());
    setIdle(opId);
    workerEnrollOpId_ = 0;
    enrollStage_ = 0;
    if (callbacks_.onEnrollFailed)
        callbacks_.onEnrollFailed(opId, reason);
}

bool NTIDGoodixMocSensor::runEnrollCycle(uint64_t opId) {
    std::string error;
    if (workerEnrollOpId_ != opId) {
        std::vector<goodixmoc::SensorTemplate> templates;
        if (!queryFingerList(templates, &error)) {
            failEnroll(opId, error);
            return false;
        }
        if (templates.size() >= maxTemplates_) {
            failEnroll(opId, "Goodix MOC template storage is full");
            return false;
        }
        if (!setPowerButtonShield(true, &error)) {
            failEnroll(opId, error);
            return false;
        }
        const uint8_t request[1] {0};
        goodixmoc::Packet response;
        if (!sendCommand(goodixmoc::kCmdEnrollInit,
                         0,
                         request,
                         sizeof(request),
                         kCommandTimeoutMs,
                         response,
                         nullptr,
                         &error) ||
            response.payload[0] != goodixmoc::kSuccess ||
            response.payload.size() < 1U + goodixmoc::kTemplateIdSize) {
            failEnroll(opId, error.empty() ? "Goodix MOC enrollment initialization failed" : error);
            return false;
        }
        memcpy(workerEnrollTemplateID_, response.payload.data() + 1U, sizeof(workerEnrollTemplateID_));
        workerEnrollOpId_ = opId;
        enrollStage_ = 0;
    }

    if (!isActive(opId, Mode::Enroll))
        return false;

    const uint8_t captureRequest[3] {0, kEnrollQualityThreshold, kEnrollCoverageThreshold};
    goodixmoc::Packet response;
    bool timedOut = false;
    if (!sendCommand(goodixmoc::kCmdCapture,
                     0,
                     captureRequest,
                     sizeof(captureRequest),
                     kFingerWaitTimeoutMs,
                     response,
                     &timedOut,
                     &error)) {
        if (timedOut && isActive(opId, Mode::Enroll))
            return true;
        if (isActive(opId, Mode::Enroll))
            failEnroll(opId, error);
        return false;
    }
    if (response.payload[0] != goodixmoc::kSuccess || response.payload.size() < 3U) {
        if (callbacks_.onCaptureFeedback && isActive(opId, Mode::Enroll))
            callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        return true;
    }
    if (!isActive(opId, Mode::Enroll))
        return false;
    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    const uint8_t updateRequest[3] {1, kEnrollImageThreshold, kEnrollOverlapThreshold};
    if (!sendCommand(goodixmoc::kCmdEnroll,
                     0,
                     updateRequest,
                     sizeof(updateRequest),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     &error) ||
        response.payload.size() < 3U) {
        if (isActive(opId, Mode::Enroll))
            failEnroll(opId, error.empty() ? "Goodix MOC enrollment sample failed" : error);
        return false;
    }
    const bool rollback = response.payload[0] >= 0x80U;
    const bool overlap = response.payload[2] > kEnrollOverlapThreshold;

    const uint8_t fingerUpRequest[1] {0};
    do {
        timedOut = false;
        if (!sendCommand(goodixmoc::kCmdFingerMode,
                         goodixmoc::kCmdSetFingerUp,
                         fingerUpRequest,
                         sizeof(fingerUpRequest),
                         kFingerWaitTimeoutMs,
                         response,
                         &timedOut,
                         &error)) {
            if (timedOut && isActive(opId, Mode::Enroll))
                continue;
            if (isActive(opId, Mode::Enroll))
                failEnroll(opId, error);
            return false;
        }
        if (response.payload[0] == goodixmoc::kErrorWaitFingerUpTimeout)
            continue;
        if (response.payload[0] != goodixmoc::kSuccess) {
            if (isActive(opId, Mode::Enroll))
                failEnroll(opId, "Goodix MOC failed while waiting for finger removal");
            return false;
        }
        break;
    } while (isActive(opId, Mode::Enroll));

    if (!isActive(opId, Mode::Enroll))
        return false;
    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();

    if (overlap || rollback) {
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(opId,
                                         overlap ? NTIDCaptureFeedback::Moved : NTIDCaptureFeedback::PoorQuality);
        return true;
    }

    enrollStage_++;
    if (callbacks_.onEnrollProgress)
        callbacks_.onEnrollProgress(opId, enrollStage_, kEnrollSamples);
    if (enrollStage_ < kEnrollSamples)
        return true;

    const uint8_t duplicateRequest[3] {0, kEnrollQualityThreshold, kEnrollCoverageThreshold};
    if (!sendCommand(goodixmoc::kCmdCheckDuplicate,
                     0,
                     duplicateRequest,
                     sizeof(duplicateRequest),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     &error)) {
        failEnroll(opId, error);
        return false;
    }
    if (response.payload[0] != goodixmoc::kSuccess) {
        failEnroll(opId, "finger is already enrolled on the Goodix MOC sensor");
        return false;
    }

    std::string sensorUserID;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        sensorUserID = userIDForUUID(enrollUUID_);
    }
    std::vector<uint8_t> commitRequest;
    if (!goodixmoc::encodeTemplateID(workerEnrollTemplateID_,
                                    reinterpret_cast<const uint8_t *>(sensorUserID.data()),
                                    sensorUserID.size(),
                                    commitRequest)) {
        failEnroll(opId, "failed to encode NativeTouchID MOC template identifier");
        return false;
    }
    if (!sendCommand(goodixmoc::kCmdCommitEnrollment,
                     0,
                     commitRequest.data(),
                     commitRequest.size(),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     &error) ||
        response.payload[0] != goodixmoc::kSuccess) {
        failEnroll(opId, error.empty() ? "Goodix MOC failed to store the enrolled template" : error);
        return false;
    }

    uint8_t uuid[16] {};
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        memcpy(uuid, enrollUUID_, sizeof(uuid));
    }
    std::vector<uint8_t> templateBlob = encodeTemplateBlob(uuid, workerEnrollTemplateID_);
    if (!setPowerButtonShield(false, &error))
        logMsg("failed to release power-button shield after enrollment: %s", error.c_str());
    setIdle(opId);
    workerEnrollOpId_ = 0;
    enrollStage_ = 0;
    if (callbacks_.onEnrollCompleted)
        callbacks_.onEnrollCompleted(opId, templateBlob);
    return true;
}

bool NTIDGoodixMocSensor::runMatchCycle(uint64_t opId,
                                       const std::vector<GalleryEntry> &gallery,
                                       bool extendEnroll) {
    std::string error;
    if (!setPowerButtonShield(true, &error)) {
        logMsg("failed to enable power-button shield: %s", error.c_str());
        setIdle(opId);
        return false;
    }

    const uint8_t captureRequest[3] {1, 0, 0x23U};
    goodixmoc::Packet response;
    bool timedOut = false;
    if (!sendCommand(goodixmoc::kCmdCapture,
                     0,
                     captureRequest,
                     sizeof(captureRequest),
                     kFingerWaitTimeoutMs,
                     response,
                     &timedOut,
                     &error)) {
        if (timedOut && isActive(opId, Mode::Match))
            return true;
        if (isActive(opId, Mode::Match))
            logMsg("capture failed: %s", error.c_str());
        return false;
    }
    if (response.payload[0] != goodixmoc::kSuccess || response.payload.size() < 3U)
        return true;
    if (!isActive(opId, Mode::Match))
        return false;
    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    const uint8_t identifyRequest[goodixmoc::kTemplateIdSize] {};
    if (!sendCommand(goodixmoc::kCmdIdentify,
                     0,
                     identifyRequest,
                     sizeof(identifyRequest),
                     kCommandTimeoutMs,
                     response,
                     nullptr,
                     &error)) {
        logMsg("identify failed: %s", error.c_str());
        return false;
    }

    bool matched = false;
    if (response.payload[0] == goodixmoc::kSuccess && response.payload.size() >= 10U) {
        const size_t templateLength = static_cast<size_t>(response.payload[8]) |
                                      (static_cast<size_t>(response.payload[9]) << 8);
        goodixmoc::SensorTemplate result {};
        if (templateLength <= response.payload.size() - 10U &&
            goodixmoc::parseTemplateID(response.payload.data() + 10U, templateLength, result)) {
            uint8_t matchedUUID[16] {};
            if (uuidFromUserID(result.userID, matchedUUID)) {
                for (const GalleryEntry &entry : gallery) {
                    if (memcmp(entry.uuid, matchedUUID, sizeof(matchedUUID)) == 0 &&
                        memcmp(entry.templateID, result.templateID, sizeof(entry.templateID)) == 0) {
                        matched = true;
                        if (isActive(opId, Mode::Match) && callbacks_.onMatchResult)
                            callbacks_.onMatchResult(opId, entry.uid, entry.uuid, nullptr);
                        break;
                    }
                }
            }
        }
    }
    if (!matched && isActive(opId, Mode::Match) && callbacks_.onNoMatch)
        callbacks_.onNoMatch(opId);

    const uint8_t fingerUpRequest[1] {0};
    do {
        timedOut = false;
        if (!sendCommand(goodixmoc::kCmdFingerMode,
                         goodixmoc::kCmdSetFingerUp,
                         fingerUpRequest,
                         sizeof(fingerUpRequest),
                         kFingerWaitTimeoutMs,
                         response,
                         &timedOut,
                         &error)) {
            if (timedOut && isActive(opId, Mode::Match))
                continue;
            logMsg("finger-up wait failed: %s", error.c_str());
            break;
        }
        if (response.payload[0] == goodixmoc::kErrorWaitFingerUpTimeout)
            continue;
        if (response.payload[0] != goodixmoc::kSuccess)
            logMsg("sensor returned 0x%02x while waiting for finger removal", response.payload[0]);
        break;
    } while (isActive(opId, Mode::Match));

    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    if (!extendEnroll) {
        std::string shieldError;
        if (!setPowerButtonShield(false, &shieldError) && !shieldError.empty())
            logMsg("failed to release power-button shield after match: %s", shieldError.c_str());
    }
    return true;
}

bool NTIDGoodixMocSensor::runPresenceCycle(uint64_t opId) {
    std::string error;
    if (!setPowerButtonShield(true, &error)) {
        logMsg("failed to enable power-button shield: %s", error.c_str());
        setIdle(opId);
        return false;
    }
    const uint8_t captureRequest[3] {1, 0, 0x23U};
    goodixmoc::Packet response;
    bool timedOut = false;
    if (!sendCommand(goodixmoc::kCmdCapture,
                     0,
                     captureRequest,
                     sizeof(captureRequest),
                     kFingerWaitTimeoutMs,
                     response,
                     &timedOut,
                     &error)) {
        if (timedOut && isActive(opId, Mode::Presence))
            return true;
        if (isActive(opId, Mode::Presence))
            logMsg("presence capture failed: %s", error.c_str());
        return false;
    }
    if (response.payload[0] != goodixmoc::kSuccess || response.payload.size() < 3U)
        return true;
    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    const uint8_t fingerUpRequest[1] {0};
    do {
        timedOut = false;
        if (!sendCommand(goodixmoc::kCmdFingerMode,
                         goodixmoc::kCmdSetFingerUp,
                         fingerUpRequest,
                         sizeof(fingerUpRequest),
                         kFingerWaitTimeoutMs,
                         response,
                         &timedOut,
                         &error)) {
            if (timedOut && isActive(opId, Mode::Presence))
                continue;
            logMsg("presence finger-up wait failed: %s", error.c_str());
            break;
        }
        if (response.payload[0] == goodixmoc::kErrorWaitFingerUpTimeout)
            continue;
        break;
    } while (isActive(opId, Mode::Presence));

    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    return true;
}

void NTIDGoodixMocSensor::workerLoop() {
    while (!stopping_.load()) {
        Mode mode = Mode::Idle;
        uint64_t opId = 0;
        PendingDelete deletion {};
        bool haveDeletion = false;
        std::vector<GalleryEntry> gallery;
        bool extendEnroll = false;

        {
            std::unique_lock<std::mutex> lock(stateMutex_);
            stateCv_.wait(lock, [this]() {
                return stopping_.load() ||
                       (!sleeping_.load() && (mode_ != Mode::Idle || !pendingDeletes_.empty()));
            });
            if (stopping_.load())
                break;
            mode = mode_;
            opId = activeOpId_;
            if (!pendingDeletes_.empty()) {
                deletion = std::move(pendingDeletes_.front());
                pendingDeletes_.erase(pendingDeletes_.begin());
                haveDeletion = true;
            }
            gallery = gallery_;
            extendEnroll = extendEnroll_;
        }

        if (haveDeletion) {
            std::string error;
            if (!deleteTemplate(deletion, &error))
                logMsg("could not remove identity template: %s", error.c_str());
            continue;
        }
        if (mode == Mode::Idle) {
            if (powerButtonShieldOn_) {
                std::string error;
                if (!setPowerButtonShield(false, &error) && !error.empty())
                    logMsg("failed to release power-button shield: %s", error.c_str());
            }
            continue;
        }

        bool ok = true;
        switch (mode) {
        case Mode::Enroll:
            ok = runEnrollCycle(opId);
            break;
        case Mode::Match:
            ok = runMatchCycle(opId, gallery, extendEnroll);
            break;
        case Mode::Presence:
            ok = runPresenceCycle(opId);
            break;
        case Mode::Idle:
            break;
        }
        if (!ok && !stopping_.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}
