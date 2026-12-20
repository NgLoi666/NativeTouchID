//
// goodixmoc_proto.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "goodixmoc_proto.hpp"

#include <string.h>
#include <utility>

namespace goodixmoc {

static void setError(std::string *errorOut, const char *message) {
    if (errorOut)
        *errorOut = message;
}

static uint16_t readLE16(const uint8_t *data) {
    return static_cast<uint16_t>(data[0]) | (static_cast<uint16_t>(data[1]) << 8);
}

static void writeLE16(uint8_t *data, uint16_t value) {
    data[0] = static_cast<uint8_t>(value & 0xFFU);
    data[1] = static_cast<uint8_t>((value >> 8) & 0xFFU);
}

uint32_t crc32(const uint8_t *data, size_t length) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < length; i++) {
        uint8_t value = data[i];
        for (unsigned bit = 0; bit < 8; bit++) {
            const uint32_t mix = (crc ^ value) & 1U;
            crc >>= 1;
            if (mix)
                crc ^= 0xEDB88320U;
            value >>= 1;
        }
    }
    return ~crc;
}

static uint8_t crc8(const uint8_t *data, size_t length) {
    uint16_t crc = 0;
    for (size_t i = 0; i < length; i++) {
        crc ^= static_cast<uint16_t>(data[i]) << 8;
        for (unsigned bit = 0; bit < 8; bit++) {
            if ((crc & 0x8000U) != 0U)
                crc ^= 0x8380U;
            crc <<= 1;
        }
    }
    return static_cast<uint8_t>(~(crc >> 8));
}

bool encodePacket(uint8_t command,
                  uint8_t subcommand,
                  uint8_t sequence,
                  const uint8_t *payload,
                  size_t payloadLength,
                  std::vector<uint8_t> &packetOut) {
    if ((!payload && payloadLength != 0) || payloadLength > UINT16_MAX - 4U)
        return false;

    const size_t totalLength = 8U + payloadLength + 4U;
    packetOut.assign(totalLength, 0);
    packetOut[0] = command;
    packetOut[1] = subcommand;
    packetOut[2] = 0;
    packetOut[3] = sequence;
    writeLE16(packetOut.data() + 4, static_cast<uint16_t>(payloadLength + 4U));
    packetOut[6] = crc8(packetOut.data(), 6U);
    packetOut[7] = static_cast<uint8_t>(~packetOut[6]);
    if (payloadLength != 0)
        memcpy(packetOut.data() + 8, payload, payloadLength);

    const uint32_t crc = crc32(packetOut.data(), 8U + payloadLength);
    uint8_t *crcOut = packetOut.data() + 8U + payloadLength;
    crcOut[0] = static_cast<uint8_t>(crc & 0xFFU);
    crcOut[1] = static_cast<uint8_t>((crc >> 8) & 0xFFU);
    crcOut[2] = static_cast<uint8_t>((crc >> 16) & 0xFFU);
    crcOut[3] = static_cast<uint8_t>((crc >> 24) & 0xFFU);
    return true;
}

bool decodePacket(const uint8_t *data, size_t length, Packet &packetOut, std::string *errorOut) {
    if (!data || length < 12U)
        return (setError(errorOut, "Goodix MOC packet is shorter than its header"), false);
    if (length > kMaxPacketSize)
        return (setError(errorOut, "Goodix MOC packet exceeds the size limit"), false);

    const uint16_t bodyAndCrcLength = readLE16(data + 4);
    // USB bulk transfers are padded to the endpoint max packet size, so the
    // transfer may be longer than the packet described by the header.
    if (bodyAndCrcLength < 4U || static_cast<size_t>(bodyAndCrcLength) + 8U > length)
        return (setError(errorOut, "Goodix MOC packet has an invalid length"), false);
    if (data[6] != crc8(data, 6U) || data[7] != static_cast<uint8_t>(~data[6]))
        return (setError(errorOut, "Goodix MOC header checksum mismatch"), false);

    const size_t payloadLength = static_cast<size_t>(bodyAndCrcLength) - 4U;
    const uint32_t expectedCrc = crc32(data, 8U + payloadLength);
    const uint8_t *crcData = data + 8U + payloadLength;
    const uint32_t actualCrc = static_cast<uint32_t>(crcData[0]) |
                               (static_cast<uint32_t>(crcData[1]) << 8) |
                               (static_cast<uint32_t>(crcData[2]) << 16) |
                               (static_cast<uint32_t>(crcData[3]) << 24);
    if (actualCrc != expectedCrc)
        return (setError(errorOut, "Goodix MOC packet checksum mismatch"), false);

    packetOut.command = data[0];
    packetOut.subcommand = data[1];
    packetOut.payload.assign(data + 8U, data + 8U + payloadLength);
    return true;
}

bool parseTemplateID(const uint8_t *data, size_t length, SensorTemplate &templateOut) {
    constexpr size_t kMinimumLength = 69U;
    if (!data || length < kMinimumLength || data[0] != 67U)
        return false;

    const size_t userIDLength = data[68];
    if (userIDLength > 56U || 69U + userIDLength > length)
        return false;

    SensorTemplate parsed {};
    parsed.fingerIndex = data[2];
    memcpy(parsed.templateID, data + 36U, kTemplateIdSize);
    parsed.userID.assign(data + 69U, data + 69U + userIDLength);
    templateOut = std::move(parsed);
    return true;
}

bool parseFingerList(const uint8_t *data, size_t length, std::vector<SensorTemplate> &templatesOut) {
    templatesOut.clear();
    if (!data || length < 2U || data[0] != kSuccess)
        return false;

    const size_t count = data[1];
    if (count > kMaxTemplates)
        return false;

    size_t offset = 2U;
    std::vector<SensorTemplate> parsed;
    parsed.reserve(count);
    for (size_t i = 0; i < count; i++) {
        if (offset + 2U > length)
            return false;
        const size_t itemLength = readLE16(data + offset);
        offset += 2U;
        if (itemLength > length - offset)
            return false;
        SensorTemplate item {};
        if (!parseTemplateID(data + offset, itemLength, item))
            return false;
        parsed.push_back(std::move(item));
        offset += itemLength;
    }

    if (offset != length)
        return false;
    templatesOut = std::move(parsed);
    return true;
}

bool encodeTemplateID(const uint8_t templateID[kTemplateIdSize],
                      const uint8_t *userID,
                      size_t userIDLength,
                      std::vector<uint8_t> &encodedOut) {
    if (!templateID || !userID || userIDLength == 0 || userIDLength > 56U)
        return false;

    const size_t recordLength = 70U + userIDLength;
    encodedOut.assign(recordLength + 2U, 0);
    writeLE16(encodedOut.data(), static_cast<uint16_t>(recordLength));
    size_t offset = 2U;
    encodedOut[offset++] = 67U;
    encodedOut[offset++] = 1U;
    encodedOut[offset++] = 1U;
    encodedOut[offset++] = 0U;
    offset += 32U;
    memcpy(encodedOut.data() + offset, templateID, kTemplateIdSize);
    offset += kTemplateIdSize;
    encodedOut[offset++] = static_cast<uint8_t>(userIDLength);
    memcpy(encodedOut.data() + offset, userID, userIDLength);
    offset += userIDLength;
    return offset + 1U == encodedOut.size();
}

bool buildSensorConfig(uint8_t enrollSamples, std::vector<uint8_t> &configOut) {
    if (enrollSamples == 0)
        return false;

    static constexpr uint8_t kConfig[26] = {
        0x00U, 0x00U, 0x64U, 0x50U, 0x0FU, 0x41U, 0x08U, 0x0AU, 0x18U,
        0x00U, 0x00U, 0x23U, 0x00U, 0x00U, 0x01U, 0x01U, 0x00U, 0x01U,
        0x01U, 0x01U, 0x01U, 0x00U, 0x01U, 0x01U, 0x05U, 0x05U,
    };

    configOut.assign(128U, 0);
    memcpy(configOut.data(), kConfig, sizeof(kConfig));
    configOut[6] = enrollSamples;
    configOut[26] = 1U;
    const uint32_t crc = crc32(configOut.data(), 124U);
    configOut[124] = static_cast<uint8_t>(crc & 0xFFU);
    configOut[125] = static_cast<uint8_t>((crc >> 8) & 0xFFU);
    configOut[126] = static_cast<uint8_t>((crc >> 16) & 0xFFU);
    configOut[127] = static_cast<uint8_t>((crc >> 24) & 0xFFU);
    return true;
}

}
