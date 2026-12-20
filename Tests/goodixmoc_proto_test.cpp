#include "../NativeTouchID/daemon/sensors/goodixmoc/goodixmoc_proto.hpp"

#include <assert.h>
#include <string.h>

int main() {
    static constexpr uint8_t kCrcInput[] = "123456789";
    assert(goodixmoc::crc32(kCrcInput, sizeof(kCrcInput) - 1U) == 0xCBF43926U);

    const uint8_t payload[] {0x01U, 0x02U, 0x03U, 0x04U};
    std::vector<uint8_t> encoded;
    assert(goodixmoc::encodePacket(0xA2U, 0, 7, payload, sizeof(payload), encoded));
    goodixmoc::Packet packet;
    assert(goodixmoc::decodePacket(encoded.data(), encoded.size(), packet));
    assert(packet.command == 0xA2U);
    assert(packet.subcommand == 0);
    assert(packet.payload.size() == sizeof(payload));
    assert(memcmp(packet.payload.data(), payload, sizeof(payload)) == 0);

    // Bulk transfers are padded to the endpoint max packet size (64 bytes).
    std::vector<uint8_t> padded = encoded;
    padded.resize(64U, 0);
    assert(goodixmoc::decodePacket(padded.data(), padded.size(), packet));
    assert(packet.command == 0xA2U);
    assert(packet.subcommand == 0);
    assert(packet.payload.size() == sizeof(payload));
    assert(memcmp(packet.payload.data(), payload, sizeof(payload)) == 0);
    assert(!goodixmoc::decodePacket(padded.data(), encoded.size() - 1U, packet));

    encoded.back() ^= 0x80U;
    std::string error;
    assert(!goodixmoc::decodePacket(encoded.data(), encoded.size(), packet, &error));
    assert(!error.empty());

    uint8_t templateID[goodixmoc::kTemplateIdSize];
    for (size_t i = 0; i < sizeof(templateID); i++)
        templateID[i] = static_cast<uint8_t>(i);
    const uint8_t userID[] {'N', 'T', 'I', 'D', '-', 'u', 's', 'e', 'r'};
    std::vector<uint8_t> encodedTemplate;
    assert(goodixmoc::encodeTemplateID(templateID, userID, sizeof(userID), encodedTemplate));

    goodixmoc::SensorTemplate parsedTemplate;
    assert(goodixmoc::parseTemplateID(encodedTemplate.data() + 2U, encodedTemplate.size() - 3U, parsedTemplate));
    assert(parsedTemplate.fingerIndex == 1U);
    assert(memcmp(parsedTemplate.templateID, templateID, sizeof(templateID)) == 0);
    assert(parsedTemplate.userID.size() == sizeof(userID));
    assert(memcmp(parsedTemplate.userID.data(), userID, sizeof(userID)) == 0);
    assert(!goodixmoc::parseTemplateID(encodedTemplate.data() + 2U, 68U, parsedTemplate));

    std::vector<uint8_t> fingerList {goodixmoc::kSuccess, 1U};
    fingerList.insert(fingerList.end(), encodedTemplate.begin(), encodedTemplate.begin() + 2);
    fingerList.insert(fingerList.end(), encodedTemplate.begin() + 2, encodedTemplate.end());
    std::vector<goodixmoc::SensorTemplate> templates;
    assert(goodixmoc::parseFingerList(fingerList.data(), fingerList.size(), templates));
    assert(templates.size() == 1U);
    assert(memcmp(templates[0].templateID, templateID, sizeof(templateID)) == 0);
    fingerList.push_back(0);
    assert(!goodixmoc::parseFingerList(fingerList.data(), fingerList.size(), templates));

    std::vector<uint8_t> config;
    assert(goodixmoc::buildSensorConfig(12U, config));
    assert(config.size() == 128U);
    assert(config[6] == 12U);
    assert(config[26] == 1U);
    assert(!goodixmoc::buildSensorConfig(0U, config));
}
