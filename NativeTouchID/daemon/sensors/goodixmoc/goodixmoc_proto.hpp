//
// goodixmoc_proto.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef GOODIXMOC_PROTO_HPP
#define GOODIXMOC_PROTO_HPP

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace goodixmoc {

constexpr uint16_t kVendorID = 0x27C6U;
constexpr uint16_t kProductID = 0x63CCU;
constexpr uint8_t kUSBInterface = 0U;
constexpr uint8_t kEndpointOut = 0x01U;
constexpr uint8_t kEndpointIn = 0x83U;

constexpr uint8_t kCmdEnroll = 0xA0U;
constexpr uint8_t kCmdEnrollInit = 0xA1U;
constexpr uint8_t kCmdCapture = 0xA2U;
constexpr uint8_t kCmdCheckDuplicate = 0xA3U;
constexpr uint8_t kCmdCommitEnrollment = 0xA4U;
constexpr uint8_t kCmdIdentify = 0xA5U;
constexpr uint8_t kCmdGetFingerList = 0xA6U;
constexpr uint8_t kCmdDeleteTemplate = 0xA7U;
constexpr uint8_t kCmdGetVersion = 0xD0U;
constexpr uint8_t kCmdUpdateConfig = 0xC0U;
constexpr uint8_t kCmdFingerMode = 0xB0U;
constexpr uint8_t kCmdPowerButtonShield = 0xE0U;
constexpr uint8_t kResponseCommand = 0xAAU;

constexpr uint8_t kCmdDeleteAll = 0x01U;
constexpr uint8_t kCmdSetFingerUp = 0x02U;
constexpr uint8_t kCmdShieldOff = 0x00U;
constexpr uint8_t kCmdShieldOn = 0x01U;
constexpr uint8_t kCmdWriteConfigToFlash = 0x01U;

constexpr uint8_t kSuccess = 0x00U;
constexpr uint8_t kErrorFingerIDNotFound = 0x9CU;
constexpr uint8_t kErrorWaitFingerUpTimeout = 0xC7U;
constexpr uint8_t kErrorNoAvailableSpace = 0x8FU;
constexpr size_t kTemplateIdSize = 32U;
constexpr size_t kMaxTemplates = 20U;
constexpr size_t kMaxPacketSize = 64U * 1024U;

struct Packet {
    uint8_t command {0};
    uint8_t subcommand {0};
    std::vector<uint8_t> payload;
};

struct SensorTemplate {
    uint8_t fingerIndex {0};
    uint8_t templateID[kTemplateIdSize] {};
    std::vector<uint8_t> userID;
};

uint32_t crc32(const uint8_t *data, size_t length);
bool encodePacket(uint8_t command,
                  uint8_t subcommand,
                  uint8_t sequence,
                  const uint8_t *payload,
                  size_t payloadLength,
                  std::vector<uint8_t> &packetOut);
bool decodePacket(const uint8_t *data, size_t length, Packet &packetOut, std::string *errorOut = nullptr);
bool parseTemplateID(const uint8_t *data, size_t length, SensorTemplate &templateOut);
bool parseFingerList(const uint8_t *data, size_t length, std::vector<SensorTemplate> &templatesOut);
bool encodeTemplateID(const uint8_t templateID[kTemplateIdSize],
                      const uint8_t *userID,
                      size_t userIDLength,
                      std::vector<uint8_t> &encodedOut);
bool buildSensorConfig(uint8_t enrollSamples, std::vector<uint8_t> &configOut);

}

#endif
