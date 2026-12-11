//
// goodix533c_proto.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "goodix533c_proto.hpp"

#include <algorithm>
#include <ctype.h>
#include <string.h>

namespace goodix533c {

const uint8_t kDefaultZeroPsk[32] {};

const uint8_t kDefaultZeroPskSha256[32] {
    0x66, 0x68, 0x7a, 0xad, 0xf8, 0x62, 0xbd, 0x77, 0x6c, 0x8f, 0xc1, 0x8b, 0x8e, 0x9f, 0x8e, 0x20,
    0x08, 0x97, 0x14, 0x85, 0x6e, 0xe2, 0x33, 0xb3, 0x90, 0x2a, 0x59, 0x1d, 0x0d, 0x5f, 0x29, 0x25,
};

static constexpr uint16_t kTagTcode = 0x005CU;
static constexpr uint16_t kTagDacL = 0x0220U;
static constexpr uint16_t kTagDeltaDown = 0x0082U;

// clang-format off
static const uint8_t kOtpHashTable[256] {
    0x00, 0x07, 0x0e, 0x09, 0x1c, 0x1b, 0x12, 0x15, 0x38, 0x3f, 0x36, 0x31, 0x24, 0x23, 0x2a, 0x2d,
    0x70, 0x77, 0x7e, 0x79, 0x6c, 0x6b, 0x62, 0x65, 0x48, 0x4f, 0x46, 0x41, 0x54, 0x53, 0x5a, 0x5d,
    0xe0, 0xe7, 0xee, 0xe9, 0xfc, 0xfb, 0xf2, 0xf5, 0xd8, 0xdf, 0xd6, 0xd1, 0xc4, 0xc3, 0xca, 0xcd,
    0x90, 0x97, 0x9e, 0x99, 0x8c, 0x8b, 0x82, 0x85, 0xa8, 0xaf, 0xa6, 0xa1, 0xb4, 0xb3, 0xba, 0xbd,
    0xc7, 0xc0, 0xc9, 0xce, 0xdb, 0xdc, 0xd5, 0xd2, 0xff, 0xf8, 0xf1, 0xf6, 0xe3, 0xe4, 0xed, 0xea,
    0xb7, 0xb0, 0xb9, 0xbe, 0xab, 0xac, 0xa5, 0xa2, 0x8f, 0x88, 0x81, 0x86, 0x93, 0x94, 0x9d, 0x9a,
    0x27, 0x20, 0x29, 0x2e, 0x3b, 0x3c, 0x35, 0x32, 0x1f, 0x18, 0x11, 0x16, 0x03, 0x04, 0x0d, 0x0a,
    0x57, 0x50, 0x59, 0x5e, 0x4b, 0x4c, 0x45, 0x42, 0x6f, 0x68, 0x61, 0x66, 0x73, 0x74, 0x7d, 0x7a,
    0x89, 0x8e, 0x87, 0x80, 0x95, 0x92, 0x9b, 0x9c, 0xb1, 0xb6, 0xbf, 0xb8, 0xad, 0xaa, 0xa3, 0xa4,
    0xf9, 0xfe, 0xf7, 0xf0, 0xe5, 0xe2, 0xeb, 0xec, 0xc1, 0xc6, 0xcf, 0xc8, 0xdd, 0xda, 0xd3, 0xd4,
    0x69, 0x6e, 0x67, 0x60, 0x75, 0x72, 0x7b, 0x7c, 0x51, 0x56, 0x5f, 0x58, 0x4d, 0x4a, 0x43, 0x44,
    0x19, 0x1e, 0x17, 0x10, 0x05, 0x02, 0x0b, 0x0c, 0x21, 0x26, 0x2f, 0x28, 0x3d, 0x3a, 0x33, 0x34,
    0x4e, 0x49, 0x40, 0x47, 0x52, 0x55, 0x5c, 0x5b, 0x76, 0x71, 0x78, 0x7f, 0x6a, 0x6d, 0x64, 0x63,
    0x3e, 0x39, 0x30, 0x37, 0x22, 0x25, 0x2c, 0x2b, 0x06, 0x01, 0x08, 0x0f, 0x1a, 0x1d, 0x14, 0x13,
    0xae, 0xa9, 0xa0, 0xa7, 0xb2, 0xb5, 0xbc, 0xbb, 0x96, 0x91, 0x98, 0x9f, 0x8a, 0x8d, 0x84, 0x83,
    0xde, 0xd9, 0xd0, 0xd7, 0xc2, 0xc5, 0xcc, 0xcb, 0xe6, 0xe1, 0xe8, 0xef, 0xfa, 0xfd, 0xf4, 0xf3,
};

static const uint8_t kDefaultConfig[kConfigSize] {
    0x40, 0x11, 0x6c, 0x7d, 0x28, 0xa5, 0x28, 0xcd, 0x1c, 0xe9, 0x10, 0xf9, 0x00, 0xf9, 0x00, 0xf9,
    0x00, 0x04, 0x02, 0x00, 0x00, 0x08, 0x00, 0x11, 0x11, 0xba, 0x00, 0x01, 0x80, 0xca, 0x00, 0x07,
    0x00, 0x84, 0x00, 0xbe, 0xb2, 0x86, 0x00, 0xc5, 0xb9, 0x88, 0x00, 0xb5, 0xad, 0x8a, 0x00, 0x9d,
    0x95, 0x8c, 0x00, 0x00, 0xbe, 0x8e, 0x00, 0x00, 0xc5, 0x90, 0x00, 0x00, 0xb5, 0x92, 0x00, 0x00,
    0x9d, 0x94, 0x00, 0x00, 0xaf, 0x96, 0x00, 0x00, 0xbf, 0x98, 0x00, 0x00, 0xb6, 0x9a, 0x00, 0x00,
    0xa7, 0x30, 0x00, 0x6c, 0x1c, 0x50, 0x00, 0x01, 0x05, 0xd0, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00,
    0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x26, 0x00, 0x00, 0x12, 0x20, 0x00, 0x10,
    0x40, 0x12, 0x00, 0x03, 0x04, 0x02, 0x02, 0x16, 0x21, 0x2c, 0x02, 0x0a, 0x03, 0x2a, 0x01, 0x02,
    0x00, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x05, 0x04, 0x5c, 0x00, 0x00,
    0x01, 0x56, 0x00, 0x28, 0x20, 0x58, 0x00, 0x01, 0x00, 0x32, 0x00, 0x24, 0x02, 0x82, 0x00, 0x80,
    0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x92, 0x07, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14,
    0x00, 0x80, 0x00, 0x05, 0x04, 0x5c, 0x00, 0x00, 0x01, 0x56, 0x00, 0x08, 0x20, 0x58, 0x00, 0x03,
    0x00, 0x32, 0x00, 0x08, 0x04, 0x82, 0x00, 0x80, 0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x18,
    0x04, 0x5c, 0x00, 0x80, 0x00, 0x54, 0x00, 0x00, 0x01, 0x62, 0x00, 0x09, 0x03, 0x64, 0x00, 0x18,
    0x00, 0x82, 0x00, 0x80, 0x0c, 0x20, 0x02, 0x88, 0x0d, 0x2a, 0x01, 0x18, 0x04, 0x5c, 0x00, 0x80,
    0x00, 0x52, 0x00, 0x08, 0x00, 0x54, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x4f,
};
// clang-format on

static uint16_t readLE16(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8)); }

static uint32_t readLE32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static void replaceConfigTag(uint8_t config[kConfigSize], int sectionNum, uint16_t tag, uint16_t value) {
    const size_t base = config[1 + sectionNum * 2];
    const size_t size = config[1 + sectionNum * 2 + 1];
    for (size_t pos = base; pos + 4 <= base + size && pos + 4 <= kConfigSize - 2; pos += 4) {
        if (readLE16(config + pos) == tag) {
            config[pos + 2] = static_cast<uint8_t>(value & 0xFFU);
            config[pos + 3] = static_cast<uint8_t>((value >> 8) & 0xFFU);
        }
    }
}

static void fixConfigChecksum(uint8_t config[kConfigSize]) {
    uint32_t sum = 0xA5A5U;
    for (size_t i = 0; i < kConfigSize - 2; i += 2) {
        sum += readLE16(config + i);
        sum &= 0xFFFFU;
    }
    const uint16_t csum = static_cast<uint16_t>((0x10000U - sum) & 0xFFFFU);
    config[kConfigSize - 2] = static_cast<uint8_t>(csum & 0xFFU);
    config[kConfigSize - 1] = static_cast<uint8_t>((csum >> 8) & 0xFFU);
}

static bool computeDynamicDacMean(const uint16_t *live, const uint16_t *ref, uint16_t reg, uint32_t &meanOut) {
    uint32_t highSum = 0;
    uint32_t lowSum = 0;
    int32_t highCount = 0;
    int32_t lowCount = 0;
    uint32_t selectedSum = 0;
    uint32_t selectedCount = 0;
    uint32_t nonzero = 0;
    const uint32_t interior = (kSensorHeight - 2U) * (kSensorWidth - 2U);
    uint32_t positive = reg;
    int32_t threshold = reg;

    for (size_t i = 0; i < kSensorPixels; i++) {
        int32_t sample = static_cast<int16_t>(live[i]);
        int32_t base = static_cast<int16_t>(ref[i]);
        int32_t diff = base - sample;
        if (diff > 3800) {
            highSum += static_cast<uint32_t>(diff);
            highCount++;
        } else {
            lowSum += static_cast<uint32_t>(diff);
            lowCount++;
        }
        positive += (sample > base) ? 1U : 0U;
    }

    if (highCount > 0) {
        int32_t highMean = static_cast<int32_t>(highSum) / highCount;
        int32_t lowMean = lowCount > 0 ? static_cast<int32_t>(lowSum) / lowCount : 0;
        threshold = 3800 - (highMean - lowMean) / 4;
    }

    for (uint32_t row = 1; row < kSensorHeight - 1U; row++) {
        for (uint32_t col = 1; col < kSensorWidth - 1U; col++) {
            size_t i = static_cast<size_t>(row) * kSensorWidth + col;
            int32_t sample = static_cast<int16_t>(live[i]);
            int32_t base = static_cast<int16_t>(ref[i]);
            nonzero += (sample != 0) ? 1U : 0U;
            if (sample <= 3800 ||
                (base - sample >= threshold &&
                 threshold != 0 &&
                 (static_cast<int32_t>(positive * 10U) <= static_cast<int32_t>(kSensorPixels) || sample <= base))) {
                selectedSum += static_cast<uint32_t>(sample);
                selectedCount++;
            }
        }
    }

    if (static_cast<double>(static_cast<float>(nonzero) / static_cast<float>(interior)) > 0.95 &&
        static_cast<double>(static_cast<float>(selectedCount) / static_cast<float>(interior)) <= 0.4) {
        return false;
    }

    meanOut = selectedCount > 0 ? (selectedSum / selectedCount) : 0U;
    return true;
}

static uint16_t computeDynamicDacStep(
    uint16_t reg, uint16_t defaultDac, uint16_t tcode, uint32_t mean, bool correction) {
    const bool upward = mean > 2000U;
    const uint32_t delta = upward ? (mean - 2000U) : (2000U - mean);
    const uint16_t temp = static_cast<uint16_t>((tcode ? tcode : 128U) << 4);
    const double scaled = (static_cast<double>(delta) * 0.25) / (static_cast<double>(temp) * 0.283);
    uint16_t step = (scaled >= 0.0 && scaled < 2147483648.0) ? static_cast<uint16_t>(static_cast<int32_t>(scaled)) : 0U;
    if (step == 0)
        step = 1;

    const uint32_t field = reg & 0x1FF0U;
    uint16_t cand = 0;
    if (upward) {
        const uint32_t ceiling = 16U * (static_cast<uint32_t>(defaultDac) + 30U);
        cand =
            (field + 16U * step > ceiling) ? static_cast<uint16_t>(ceiling) : static_cast<uint16_t>(reg + 16U * step);
    } else {
        const int32_t floorTest =
            static_cast<int32_t>(16U * (static_cast<uint32_t>(defaultDac) - (correction ? 5U : 4U) + step));
        cand = (static_cast<int32_t>(field) < floorTest) ? static_cast<uint16_t>(16U * defaultDac - 64U)
                                                         : static_cast<uint16_t>(reg - 16U * step);
    }
    return static_cast<uint16_t>(reg ^ ((cand ^ reg) & 0x1FF0U));
}

void PackStream::push(const uint8_t *data, size_t len) {
    if (data && len > 0)
        buf_.insert(buf_.end(), data, data + len);
}

void PackStream::clear() { buf_.clear(); }

bool PackStream::takeNextPack(OuterPack &packOut, bool &protocolErrorOut) {
    protocolErrorOut = false;

    // Valid packs never start with 0x00, so skip zero padding between 64-byte USB chunks.
    size_t pad = 0;
    while (pad < buf_.size() && buf_[pad] == 0x00U)
        pad++;
    if (pad > 0)
        buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(pad));

    if (buf_.size() < 4)
        return false;

    const uint8_t flags = buf_[0];
    const uint8_t fam = flags >> 4;
    const uint8_t hdrSum = static_cast<uint8_t>((buf_[0] + buf_[1] + buf_[2]) & 0xFFU);
    const size_t length = static_cast<size_t>(buf_[1]) | (static_cast<size_t>(buf_[2]) << 8);

    if ((fam != 0x0AU && fam != 0x0BU) || hdrSum != buf_[3] || length > kMaxOuterPayload) {
        buf_.clear();
        protocolErrorOut = true;
        return false;
    }

    if (buf_.size() < 4 + length)
        return false;

    packOut.flags = flags;
    packOut.payload.assign(buf_.begin() + 4, buf_.begin() + static_cast<ptrdiff_t>(4 + length));
    buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(4 + length));
    return true;
}

bool isAllowedOutboundCommand(uint8_t command, const uint8_t *payload, size_t payloadLen) {
    switch (command) {
    case kCmdNop:
    case kCmdMcuGetImage:
    case kCmdFdtDown:
    case kCmdFdtUp:
    case kCmdFdtManual:
    case kCmdSleepMode:
    case kCmdReadSensorReg:
    case kCmdUploadConfig:
    case kCmdReset:
    case kCmdReadOtp:
    case kCmdFirmwareVersion:
    case kCmdEcCtrl:
    case kCmdRequestTls:
        return true;
    case kCmdPresetRead: {
        // Only allow 0xe4 as a 16-byte preset read with a zero trailing word, never as a write.
        if (!payload || payloadLen != 16U)
            return false;
        const uint32_t slot = readLE32(payload + 8);
        const uint32_t zeroWord = readLE32(payload + 12);
        return zeroWord == 0U && (slot == kSlotPskHash || slot == kSlotSealedDpapiPsk);
    }
    default:
        return false;
    }
}

bool encodeOuterPack(uint8_t flags, const uint8_t *payload, size_t payloadLen, std::vector<uint8_t> &usbPacketOut) {
    if (payloadLen > 0xFFFFU)
        return false;
    const size_t rawLen = 4U + payloadLen;
    const size_t paddedLen = ((rawLen + kUSBChunkSize - 1U) / kUSBChunkSize) * kUSBChunkSize;
    usbPacketOut.assign(paddedLen, 0x00U);

    usbPacketOut[0] = flags;
    usbPacketOut[1] = static_cast<uint8_t>(payloadLen & 0xFFU);
    usbPacketOut[2] = static_cast<uint8_t>((payloadLen >> 8) & 0xFFU);
    usbPacketOut[3] = static_cast<uint8_t>((usbPacketOut[0] + usbPacketOut[1] + usbPacketOut[2]) & 0xFFU);
    if (payload && payloadLen > 0)
        memcpy(usbPacketOut.data() + 4, payload, payloadLen);
    return true;
}

bool encodeMcuUsbPacket(
    uint8_t command, const uint8_t *payload, size_t payloadLen, bool useChecksum, std::vector<uint8_t> &usbPacketOut) {
    if (!isAllowedOutboundCommand(command, payload, payloadLen))
        return false;
    if (payloadLen + 1U > 0xFFFFU)
        return false;

    const uint16_t lenPlus1 = static_cast<uint16_t>(payloadLen + 1U);
    std::vector<uint8_t> inner;
    inner.reserve(4U + payloadLen);
    inner.push_back(command);
    inner.push_back(static_cast<uint8_t>(lenPlus1 & 0xFFU));
    inner.push_back(static_cast<uint8_t>((lenPlus1 >> 8) & 0xFFU));
    if (payload && payloadLen > 0)
        inner.insert(inner.end(), payload, payload + payloadLen);

    uint8_t csum = 0x88U;
    if (useChecksum) {
        uint8_t sum = 0;
        for (uint8_t b : inner)
            sum = static_cast<uint8_t>(sum + b);
        csum = static_cast<uint8_t>(0xAAU - sum);
    }
    inner.push_back(csum);
    return encodeOuterPack(kPackFlagsMessage, inner.data(), inner.size(), usbPacketOut);
}

bool decodeMcuMessage(const uint8_t *data, size_t len, bool verifyChecksum, McuMessage &msgOut) {
    if (!data || len < 4U)
        return false;
    const uint16_t lenPlus1 = readLE16(data + 1);
    if (lenPlus1 == 0U)
        return false;
    const size_t payloadLen = static_cast<size_t>(lenPlus1 - 1U);
    const size_t total = 3U + payloadLen + 1U;
    if (len < total)
        return false;

    if (verifyChecksum && data[total - 1U] != 0x88U) {
        uint8_t sum = 0;
        for (size_t i = 0; i < total - 1U; i++)
            sum = static_cast<uint8_t>(sum + data[i]);
        const uint8_t expected = static_cast<uint8_t>(0xAAU - sum);
        if (data[total - 1U] != expected)
            return false;
    }

    msgOut.command = data[0];
    msgOut.payload.assign(data + 3, data + 3 + payloadLen);
    return true;
}

bool decodeAck(const McuMessage &msg, AckInfo &ackOut) {
    ackOut = AckInfo {};
    if (msg.command != kCmdAck || msg.payload.size() < 2U)
        return false;
    ackOut.echoedCommand = msg.payload[0];
    ackOut.valid = (msg.payload[1] & kAckFlagValid) != 0U;
    ackOut.configLost = (msg.payload[1] & kAckFlagConfigLost) != 0U;
    return ackOut.valid;
}

bool isSupportedFirmwareString(const std::string &fw) {
    size_t p1 = fw.find('_');
    if (p1 == std::string::npos)
        return false;
    size_t p2 = fw.find('_', p1 + 1);
    if (p2 == std::string::npos)
        return false;
    size_t p3 = fw.find('_', p2 + 1);
    if (p3 == std::string::npos)
        return false;
    std::string platform = fw.substr(p1 + 1, p2 - (p1 + 1));
    for (char &ch : platform)
        ch = static_cast<char>(toupper(static_cast<unsigned char>(ch)));
    return platform == "GM168" || platform == "GM168SEC";
}

bool verifyOtpChecksum(const uint8_t *otp, size_t otpLen) {
    if (!otp || otpLen < 32U)
        return false;
    uint8_t checksum = 0;
    for (size_t i = 0; i < 32U; i++) {
        if (i != 25U)
            checksum = kOtpHashTable[checksum ^ otp[i]];
    }
    return static_cast<uint8_t>(~checksum) == otp[25];
}

bool parseOtpCalibration(const uint8_t *otp, size_t otpLen, CalibrationParams &paramsOut) {
    if (!verifyOtpChecksum(otp, otpLen))
        return false;

    paramsOut = CalibrationParams {};
    paramsOut.tcode = otp[23] != 0 ? static_cast<uint16_t>(otp[23] + 1U) : 0U;
    const uint16_t diff = static_cast<uint16_t>((otp[17] >> 1) & 0x1FU);

    if (diff == 0U) {
        paramsOut.deltaFdt = 0U;
        paramsOut.deltaDown = 0x0DU;
        paramsOut.deltaUp = 0x0BU;
    } else {
        const uint16_t rounded = static_cast<uint16_t>(diff + 5U);
        const uint16_t scaled = static_cast<uint16_t>((rounded * 0x32U) >> 4);
        paramsOut.deltaFdt = static_cast<uint16_t>(scaled / 5U);
        paramsOut.deltaDown = static_cast<uint16_t>(scaled / 3U);
        paramsOut.deltaUp = paramsOut.deltaDown > 2U ? static_cast<uint16_t>(paramsOut.deltaDown - 2U) : 0U;
    }
    paramsOut.deltaImg = 0x00C8U;

    if (otp[17] == 0U || otp[22] == 0U || otp[31] == 0U) {
        paramsOut.dacH = 0x0097U;
        paramsOut.dacL = 0x00D0U;
        paramsOut.dacFromOtp = false;
    } else {
        paramsOut.dacH = static_cast<uint16_t>(((static_cast<uint16_t>(otp[17]) << 8) ^ otp[22]) & 0x01FFU);
        paramsOut.dacL = static_cast<uint16_t>((((static_cast<uint16_t>(otp[17]) & 0x40U) << 2) ^ otp[31]) & 0x01FFU);
        paramsOut.dacFromOtp = true;
    }

    return true;
}

void buildPatchedConfig(const CalibrationParams &params, uint8_t configOut[kConfigSize]) {
    memcpy(configOut, kDefaultConfig, kConfigSize);
    if (params.tcode != 0U) {
        replaceConfigTag(configOut, 2, kTagTcode, params.tcode);
        replaceConfigTag(configOut, 3, kTagTcode, params.tcode);
        replaceConfigTag(configOut, 4, kTagTcode, params.tcode);
    }
    if (params.dacFromOtp) {
        const uint16_t dacReg = static_cast<uint16_t>((params.dacL << 4) | 8U);
        replaceConfigTag(configOut, 2, kTagDacL, dacReg);
        replaceConfigTag(configOut, 3, kTagDacL, dacReg);
    }
    replaceConfigTag(configOut, 2, kTagDeltaDown, static_cast<uint16_t>((params.deltaDown << 8) | 0x80U));
    fixConfigChecksum(configOut);
}

void generateFdtBase(const uint8_t fdtData[kFdtBaseLen], uint8_t fdtBaseOut[kFdtBaseLen]) {
    for (size_t i = 0; i < kFdtBaseLen; i += 2) {
        const uint16_t sample = readLE16(fdtData + i);
        const uint16_t encoded = static_cast<uint16_t>(((sample & 0xFFFEU) * 0x80U) + (sample >> 1));
        fdtBaseOut[i] = static_cast<uint8_t>(encoded & 0xFFU);
        fdtBaseOut[i + 1] = static_cast<uint8_t>((encoded >> 8) & 0xFFU);
    }
}

void generateFdtUpBase(const uint8_t fdtData[kFdtBaseLen],
                       uint16_t touchFlag,
                       const CalibrationParams &params,
                       uint8_t fdtBaseUpOut[kFdtBaseLen]) {
    for (size_t i = 0; i < 12U; i++) {
        uint16_t word = 0;
        if (((touchFlag >> i) & 1U) != 0U) {
            const uint16_t sample = readLE16(fdtData + i * 2U);
            const uint16_t adjusted = static_cast<uint16_t>((sample >> 1) + params.deltaDown);
            word = static_cast<uint16_t>((adjusted * 0x100U) | adjusted);
        } else {
            word = static_cast<uint16_t>((params.deltaUp * 0x100U) | params.deltaUp);
        }
        fdtBaseUpOut[i * 2U] = static_cast<uint8_t>(word & 0xFFU);
        fdtBaseUpOut[i * 2U + 1U] = static_cast<uint8_t>((word >> 8) & 0xFFU);
    }
}

FdtEventKind classifyFdtEvent(const uint8_t *payload, size_t len, uint16_t &irqOut, uint16_t &touchFlagOut) {
    irqOut = 0;
    touchFlagOut = 0;
    if (!payload || len < 2U)
        return FdtEventKind::Ignore;

    irqOut = readLE16(payload);
    if (len >= 4U)
        touchFlagOut = readLE16(payload + 2);

    switch (irqOut) {
    case 0x0000U:
    case 0x0001U:
    case 0x0004U:
    case 0x0008U:
    case 0x0010U:
    case 0x0020U:
    case 0x0040U:
        return FdtEventKind::Ignore;
    case kFdtIrqDown:
        return FdtEventKind::FingerDown;
    case kFdtIrqUp:
        return FdtEventKind::FingerUp;
    case kFdtIrqReverse:
    case kFdtIrqReverseAlt:
        return FdtEventKind::Reverse;
    case kFdtIrqManual:
        return FdtEventKind::Manual;
    default:
        return FdtEventKind::ConfigLost;
    }
}

bool decode12BitImage(const uint8_t *packed, size_t packedLen, std::vector<uint16_t> &pixelsOut) {
    if (!packed || packedLen < kPackedImageBytes)
        return false;

    pixelsOut.resize(kSensorPixels);
    size_t px = 0;
    for (size_t i = 0; i + 5 < kPackedImageBytes && px + 3 < kSensorPixels; i += 6) {
        pixelsOut[px++] = static_cast<uint16_t>(((packed[i + 0] & 0x0FU) << 8) | packed[i + 1]);
        pixelsOut[px++] = static_cast<uint16_t>((static_cast<uint16_t>(packed[i + 3]) << 4) | (packed[i + 0] >> 4));
        pixelsOut[px++] = static_cast<uint16_t>(((packed[i + 5] & 0x0FU) << 8) | packed[i + 2]);
        pixelsOut[px++] = static_cast<uint16_t>((static_cast<uint16_t>(packed[i + 4]) << 4) | (packed[i + 5] >> 4));
    }
    return px == kSensorPixels;
}

bool verifyWrappedImageCrc(const uint8_t *plain, size_t plainLen) {
    static constexpr uint32_t kMpeg2Table[256] {
        0x00000000U, 0x04C11DB7U, 0x09823B6EU, 0x0D4326D9U, 0x130476DCU, 0x17C56B6BU, 0x1A864DB2U, 0x1E475005U,
        0x2608EDB8U, 0x22C9F00FU, 0x2F8AD6D6U, 0x2B4BCB61U, 0x350C9B64U, 0x31CD86D3U, 0x3C8EA00AU, 0x384FBDBDU,
        0x4C11DB70U, 0x48D0C6C7U, 0x4593E01EU, 0x4152FDA9U, 0x5F15ADACU, 0x5BD4B01BU, 0x569796C2U, 0x52568B75U,
        0x6A1936C8U, 0x6ED82B7FU, 0x639B0DA6U, 0x675A1011U, 0x791D4014U, 0x7DDC5DA3U, 0x709F7B7AU, 0x745E66CDU,
        0x9823B6E0U, 0x9CE2AB57U, 0x91A18D8EU, 0x95609039U, 0x8B27C03CU, 0x8FE6DD8BU, 0x82A5FB52U, 0x8664E6E5U,
        0xBE2B5B58U, 0xBAEA46EFU, 0xB7A96036U, 0xB3687D81U, 0xAD2F2D84U, 0xA9EE3033U, 0xA4AD16EAU, 0xA06C0B5DU,
        0xD4326D90U, 0xD0F37027U, 0xDDB056FEU, 0xD9714B49U, 0xC7361B4CU, 0xC3F706FBU, 0xCEB42022U, 0xCA753D95U,
        0xF23A8028U, 0xF6FB9D9FU, 0xFBB8BB46U, 0xFF79A6F1U, 0xE13EF6F4U, 0xE5FFEB43U, 0xE8BCCD9AU, 0xEC7DD02DU,
        0x34867077U, 0x30476DC0U, 0x3D044B19U, 0x39C556AEU, 0x278206ABU, 0x23431B1CU, 0x2E003DC5U, 0x2AC12072U,
        0x128E9DCFU, 0x164F8078U, 0x1B0CA6A1U, 0x1FCDBB16U, 0x018AEB13U, 0x054BF6A4U, 0x0808D07DU, 0x0CC9CDCAU,
        0x7897AB07U, 0x7C56B6B0U, 0x71159069U, 0x75D48DDEU, 0x6B93DDDBU, 0x6F52C06CU, 0x6211E6B5U, 0x66D0FB02U,
        0x5E9F46BFU, 0x5A5E5B08U, 0x571D7DD1U, 0x53DC6066U, 0x4D9B3063U, 0x495A2DD4U, 0x44190B0DU, 0x40D816BAU,
        0xACA5C697U, 0xA864DB20U, 0xA527FDF9U, 0xA1E6E04EU, 0xBFA1B04BU, 0xBB60ADFCU, 0xB6238B25U, 0xB2E29692U,
        0x8AAD2B2FU, 0x8E6C3698U, 0x832F1041U, 0x87EE0DF6U, 0x99A95DF3U, 0x9D684044U, 0x902B669DU, 0x94EA7B2AU,
        0xE0B41DE7U, 0xE4750050U, 0xE9362689U, 0xEDF73B3EU, 0xF3B06B3BU, 0xF771768CU, 0xFA325055U, 0xFEF34DE2U,
        0xC6BCF05FU, 0xC27DEDE8U, 0xCF3ECB31U, 0xCBFFD686U, 0xD5B88683U, 0xD1799B34U, 0xDC3ABDEDU, 0xD8FBA05AU,
        0x690CE0EEU, 0x6DCDFD59U, 0x608EDB80U, 0x644FC637U, 0x7A089632U, 0x7EC98B85U, 0x738AAD5CU, 0x774BB0EBU,
        0x4F040D56U, 0x4BC510E1U, 0x46863638U, 0x42472B8FU, 0x5C007B8AU, 0x58C1663DU, 0x558240E4U, 0x51435D53U,
        0x251D3B9EU, 0x21DC2629U, 0x2C9F00F0U, 0x285E1D47U, 0x36194D42U, 0x32D850F5U, 0x3F9B762CU, 0x3B5A6B9BU,
        0x0315D626U, 0x07D4CB91U, 0x0A97ED48U, 0x0E56F0FFU, 0x1011A0FAU, 0x14D0BD4DU, 0x19939B94U, 0x1D528623U,
        0xF12F560EU, 0xF5EE4BB9U, 0xF8AD6D60U, 0xFC6C70D7U, 0xE22B20D2U, 0xE6EA3D65U, 0xEBA91BBCU, 0xEF68060BU,
        0xD727BBB6U, 0xD3E6A601U, 0xDEA580D8U, 0xDA649D6FU, 0xC423CD6AU, 0xC0E2D0DDU, 0xCDA1F604U, 0xC960EBB3U,
        0xBD3E8D7EU, 0xB9FF90C9U, 0xB4BCB610U, 0xB07DABA7U, 0xAE3AFBA2U, 0xAAFBE615U, 0xA7B8C0CCU, 0xA379DD7BU,
        0x9B3660C6U, 0x9FF77D71U, 0x92B45BA8U, 0x9675461FU, 0x8832161AU, 0x8CF30BADU, 0x81B02D74U, 0x857130C3U,
        0x5D8A9099U, 0x594B8D2EU, 0x5408ABF7U, 0x50C9B640U, 0x4E8EE645U, 0x4A4FFBF2U, 0x470CDD2BU, 0x43CDC09CU,
        0x7B827D21U, 0x7F436096U, 0x7200464FU, 0x76C15BF8U, 0x68860BFDU, 0x6C47164AU, 0x61043093U, 0x65C52D24U,
        0x119B4BE9U, 0x155A565EU, 0x18197087U, 0x1CD86D30U, 0x029F3D35U, 0x065E2082U, 0x0B1D065BU, 0x0FDC1BECU,
        0x3793A651U, 0x3352BBE6U, 0x3E119D3FU, 0x3AD08088U, 0x2497D08DU, 0x2056CD3AU, 0x2D15EBE3U, 0x29D4F654U,
        0xC5A92679U, 0xC1683BCEU, 0xCC2B1D17U, 0xC8EA00A0U, 0xD6AD50A5U, 0xD26C4D12U, 0xDF2F6BCBU, 0xDBEE767CU,
        0xE3A1CBC1U, 0xE760D676U, 0xEA23F0AFU, 0xEEE2ED18U, 0xF0A5BD1DU, 0xF464A0AAU, 0xF9278673U, 0xFDE69BC4U,
        0x89B8FD09U, 0x8D79E0BEU, 0x803AC667U, 0x84FBDBD0U, 0x9ABC8BD5U, 0x9E7D9662U, 0x933EB0BBU, 0x97FFAD0CU,
        0xAFB010B1U, 0xAB710D06U, 0xA6322BDFU, 0xA2F33668U, 0xBCB4666DU, 0xB8757BDAU, 0xB5365D03U, 0xB1F740B4U,
    };
    if (!plain || plainLen != kPackedImageBytes + 4U)
        return false;

    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < kPackedImageBytes; i++)
        crc = (crc << 8) ^ kMpeg2Table[((crc >> 24) ^ plain[i]) & 0xFFU];

    // MCU appends MPEG-2 CRC32 with its two 16-bit halves swapped.
    const uint8_t *tail = plain + kPackedImageBytes;
    const uint32_t expected = (static_cast<uint32_t>(tail[0]) << 8) |
                              static_cast<uint32_t>(tail[1]) |
                              (static_cast<uint32_t>(tail[2]) << 24) |
                              (static_cast<uint32_t>(tail[3]) << 16);
    return crc == expected;
}

bool isFdtBaseValid(const uint8_t first[kFdtBaseLen], const uint8_t second[kFdtBaseLen], uint16_t maxDelta) {
    if (!first || !second)
        return false;
    for (size_t i = 0; i < kFdtBaseLen; i += 2U) {
        const int a = static_cast<int>(readLE16(first + i) >> 1);
        const int b = static_cast<int>(readLE16(second + i) >> 1);
        const int delta = (b >= a) ? (b - a) : (a - b);
        if (static_cast<uint16_t>(delta) > maxDelta)
            return false;
    }
    return true;
}

uint64_t computeBasePairMad(const std::vector<uint16_t> &txOn, const std::vector<uint16_t> &txOff) {
    if (txOn.size() != kSensorPixels || txOff.size() != kSensorPixels)
        return UINT64_MAX;
    uint64_t sum = 0;
    constexpr uint32_t kBorder = 2U;
    constexpr uint64_t kInterior = (kSensorHeight - 2U * kBorder) * (kSensorWidth - 2U * kBorder);
    for (uint32_t y = kBorder; y < kSensorHeight - kBorder; y++) {
        for (uint32_t x = kBorder; x < kSensorWidth - kBorder; x++) {
            const size_t idx = static_cast<size_t>(y) * kSensorWidth + x;
            const uint16_t a = txOn[idx];
            const uint16_t b = txOff[idx];
            sum += (a >= b) ? (a - b) : (b - a);
        }
    }
    return sum / kInterior;
}

bool admitRawFingerFrame(const std::vector<uint16_t> &pixels) {
    if (pixels.size() != kSensorPixels)
        return false;
    constexpr uint32_t kBorder = 2U;
    size_t total = 0;
    size_t valid = 0;
    for (uint32_t y = kBorder; y < kSensorHeight - kBorder; y++) {
        for (uint32_t x = kBorder; x < kSensorWidth - kBorder; x++) {
            const uint16_t v = pixels[static_cast<size_t>(y) * kSensorWidth + x];
            total++;
            if (v > 100U && v < 3800U)
                valid++;
        }
    }
    return valid * 100U > total * 15U;
}

void adjustDynamicDac(DynamicDacState &state,
                      CalibrationParams &params,
                      const uint16_t *liveFrame,
                      const uint16_t *referenceFrame) {
    if (!liveFrame || !referenceFrame)
        return;

    uint16_t reg = static_cast<uint16_t>((params.dacH << 4) | 8U);
    uint32_t mean = 0;
    bool correction = false;

    if (!computeDynamicDacMean(liveFrame, referenceFrame, reg, mean)) {
        params.dacH = static_cast<uint16_t>(reg >> 4);
        return;
    }

    if (mean > 3200U || mean < 1500U) {
        uint16_t &streak = (mean > 3200U) ? state.highStreak : state.lowStreak;
        uint16_t &opposite = (mean > 3200U) ? state.lowStreak : state.highStreak;
        uint16_t wasActive = state.active;

        if (opposite < 3U)
            opposite = 0U;
        else
            wasActive = state.active = 0U;

        if (streak < 3U)
            streak++;
        if (streak < 3U) {
            params.dacH = static_cast<uint16_t>(reg >> 4);
            return;
        }
        opposite = 0U;
        if (wasActive == 0U) {
            state.active = 1U;
            state.adjustments = 0U;
        }
    } else if (state.active == 1U) {
        if (mean >= 1900U && mean <= 2100U) {
            state.active = state.highStreak = state.lowStreak = 0U;
            params.dacH = static_cast<uint16_t>(reg >> 4);
            return;
        }
        correction = true;
    } else {
        if (state.highStreak < 3U)
            state.highStreak = 0U;
        if (state.lowStreak < 3U)
            state.lowStreak = 0U;
        params.dacH = static_cast<uint16_t>(reg >> 4);
        return;
    }

    reg = computeDynamicDacStep(reg, state.defaultDac, params.tcode, mean, correction);
    state.adjustments = static_cast<uint16_t>(state.adjustments + 1U);
    params.dacH = static_cast<uint16_t>(reg >> 4);
}

bool computeDpapiBlobTotalLength(
    const uint8_t *first256, size_t len, uint32_t &totalOut, uint32_t &signOffsetOut, uint32_t &signLenOut) {
    static const uint8_t kDpapiPrefix[20] {
        0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15,
        0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
    };
    static const uint8_t kFixedSteps[5] {48, 12, 4, 12, 4};

    if (!first256 || len < 256U || memcmp(first256, kDpapiPrefix, sizeof(kDpapiPrefix)) != 0)
        return false;

    uint32_t pos = 0;
    uint32_t signLen = 0;
    for (int i = 0; i < 5; i++) {
        if (kFixedSteps[i] > len - pos)
            return false;
        pos += kFixedSteps[i];
        const uint32_t fieldLen = readLE32(first256 + pos - 4U);
        if (i == 3)
            signLen = readLE32(first256 + pos - 8U) / 8U;
        if (fieldLen > len - pos)
            return false;
        pos += fieldLen;
    }

    const uint32_t total = pos + 4U + signLen;
    if (total > kMaxDpapiSize)
        return false;

    totalOut = total;
    signOffsetOut = pos;
    signLenOut = signLen;
    return true;
}

}
