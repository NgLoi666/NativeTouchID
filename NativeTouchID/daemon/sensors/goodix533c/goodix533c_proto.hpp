//
// goodix533c_proto.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GOODIX533C_PROTO_HPP
#define GOODIX533C_PROTO_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace goodix533c {

constexpr uint16_t kVendorID = 0x27C6U;
constexpr uint16_t kProductID = 0x533CU;
constexpr uint8_t kUSBInterface = 0U;
constexpr uint8_t kEndpointOut = 0x01U;
constexpr uint8_t kEndpointIn = 0x83U;
constexpr size_t kUSBChunkSize = 64U;

constexpr uint32_t kExpectedChipID = 0x00220CA1U;
constexpr uint32_t kSensorWidth = 108U;
constexpr uint32_t kSensorHeight = 88U;
constexpr size_t kSensorPixels = kSensorWidth * kSensorHeight;
constexpr size_t kPackedImageBytes = (kSensorPixels * 3U) / 2U;
constexpr size_t kFdtBaseLen = 24U;
constexpr size_t kFdtReplyLen = 28U;
constexpr size_t kTlsDataPrefixLen = 9U;
constexpr size_t kConfigSize = 256U;
constexpr size_t kMaxOuterPayload = 16384U + 2048U + 16U;

constexpr uint8_t kPackFlagsMessage = 0xA0U;
constexpr uint8_t kPackFlagsTlsHandshake = 0xB0U;
constexpr uint8_t kPackFlagsTlsData = 0xB2U;

constexpr uint8_t kCmdNop = 0x00U;
constexpr uint8_t kCmdMcuGetImage = 0x20U;
constexpr uint8_t kCmdFdtDown = 0x32U;
constexpr uint8_t kCmdFdtUp = 0x34U;
constexpr uint8_t kCmdFdtManual = 0x36U;
constexpr uint8_t kCmdSleepMode = 0x60U;
constexpr uint8_t kCmdReadSensorReg = 0x82U;
constexpr uint8_t kCmdUploadConfig = 0x90U;
constexpr uint8_t kCmdReset = 0xA2U;
constexpr uint8_t kCmdReadOtp = 0xA6U;
constexpr uint8_t kCmdFirmwareVersion = 0xA8U;
constexpr uint8_t kCmdEcCtrl = 0xAEU;
constexpr uint8_t kCmdAck = 0xB0U;
constexpr uint8_t kCmdRequestTls = 0xD0U;
constexpr uint8_t kCmdPresetRead = 0xE4U;

constexpr uint32_t kSlotPskHash = 0xBB020001U;
constexpr uint32_t kSlotSealedDpapiPsk = 0xBB010002U;
constexpr size_t kMaxDpapiSize = 0x7F8U;

constexpr uint16_t kFdtIrqDown = 0x0002U;
constexpr uint16_t kFdtIrqReverse = 0x0080U;
constexpr uint16_t kFdtIrqReverseAlt = 0x0082U;
constexpr uint16_t kFdtIrqManual = 0x0100U;
constexpr uint16_t kFdtIrqUp = 0x0200U;

constexpr uint8_t kAckFlagValid = 0x01U;
constexpr uint8_t kAckFlagConfigLost = 0x02U;

extern const uint8_t kDefaultZeroPsk[32];
extern const uint8_t kDefaultZeroPskSha256[32];

struct OuterPack {
    uint8_t flags {0};
    std::vector<uint8_t> payload;
};

struct McuMessage {
    uint8_t command {0};
    std::vector<uint8_t> payload;
};

struct AckInfo {
    uint8_t echoedCommand {0};
    bool valid {false};
    bool configLost {false};
};

enum class FdtEventKind { Ignore, FingerDown, FingerUp, Reverse, Manual, ConfigLost };

struct CalibrationParams {
    uint16_t tcode {0};
    uint16_t deltaFdt {0};
    uint16_t deltaDown {0x0D};
    uint16_t deltaUp {0x0B};
    uint16_t deltaImg {0xC8};
    uint16_t dacH {0x97};
    uint16_t dacL {0xD0};
    bool dacFromOtp {false};
    uint8_t fdtBaseDown[kFdtBaseLen] {};
    uint8_t fdtBaseManual[kFdtBaseLen] {};
    uint8_t fdtBaseUp[kFdtBaseLen] {};
};

struct DynamicDacState {
    uint16_t defaultDac {0x97};
    uint16_t active {0};
    uint16_t adjustments {0};
    uint16_t highStreak {0};
    uint16_t lowStreak {0};
};

class PackStream {
public:
    void push(const uint8_t *data, size_t len);
    void clear();
    bool takeNextPack(OuterPack &packOut, bool &protocolErrorOut);

private:
    std::vector<uint8_t> buf_;
};

bool isAllowedOutboundCommand(uint8_t command, const uint8_t *payload, size_t payloadLen);

bool encodeOuterPack(uint8_t flags, const uint8_t *payload, size_t payloadLen, std::vector<uint8_t> &usbPacketOut);
bool encodeMcuUsbPacket(
    uint8_t command, const uint8_t *payload, size_t payloadLen, bool useChecksum, std::vector<uint8_t> &usbPacketOut);

bool decodeMcuMessage(const uint8_t *data, size_t len, bool verifyChecksum, McuMessage &msgOut);
bool decodeAck(const McuMessage &msg, AckInfo &ackOut);
bool isSupportedFirmwareString(const std::string &fw);

bool verifyOtpChecksum(const uint8_t *otp, size_t otpLen);
bool parseOtpCalibration(const uint8_t *otp, size_t otpLen, CalibrationParams &paramsOut);
void buildPatchedConfig(const CalibrationParams &params, uint8_t configOut[kConfigSize]);

void generateFdtBase(const uint8_t fdtData[kFdtBaseLen], uint8_t fdtBaseOut[kFdtBaseLen]);
void generateFdtUpBase(const uint8_t fdtData[kFdtBaseLen],
                       uint16_t touchFlag,
                       const CalibrationParams &params,
                       uint8_t fdtBaseUpOut[kFdtBaseLen]);

FdtEventKind classifyFdtEvent(const uint8_t *payload, size_t len, uint16_t &irqOut, uint16_t &touchFlagOut);

bool decode12BitImage(const uint8_t *packed, size_t packedLen, std::vector<uint16_t> &pixelsOut);
bool verifyWrappedImageCrc(const uint8_t *plain, size_t plainLen);
bool isFdtBaseValid(const uint8_t first[kFdtBaseLen], const uint8_t second[kFdtBaseLen], uint16_t maxDelta);
uint64_t computeBasePairMad(const std::vector<uint16_t> &txOn, const std::vector<uint16_t> &txOff);
bool admitRawFingerFrame(const std::vector<uint16_t> &pixels);

void adjustDynamicDac(DynamicDacState &state,
                      CalibrationParams &params,
                      const uint16_t *liveFrame,
                      const uint16_t *referenceFrame);

bool computeDpapiBlobTotalLength(
    const uint8_t *first256, size_t len, uint32_t &totalOut, uint32_t &signOffsetOut, uint32_t &signLenOut);

}

#endif
