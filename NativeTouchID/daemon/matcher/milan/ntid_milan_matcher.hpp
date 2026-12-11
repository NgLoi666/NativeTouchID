//
// ntid_milan_matcher.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_MILAN_MATCHER_HPP
#define NTID_MILAN_MATCHER_HPP

#include <memory>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

struct NTIDRawFrame {
    uint32_t width {0};
    uint32_t height {0};
    uint16_t tcode {0};
    uint16_t dacHigh {0};
    uint16_t dacLow {0};
    uint16_t sensorSubtype {12};
    uint64_t backgroundGeneration {0};
    std::vector<uint16_t> pixels16;
    std::vector<uint16_t> background16;
};

struct NTIDQualityReport {
    bool acceptable {false};
    float coverageRatio {0.0f};
    float coherence {0.0f};
    uint32_t keypointCount {0};
    std::string rejectReason;
};

struct NTIDTemplateData {
    uint32_t width {0};
    uint32_t height {0};
    uint32_t sampleCount {0};
    std::vector<uint8_t> milanBytes;
    std::shared_ptr<void> enrollState;
};

struct NTIDGalleryEntry {
    uint32_t uid {0};
    uint8_t uuid[16] {};
    NTIDTemplateData *tmpl {nullptr};
};

struct NTIDMatchResult {
    bool matched {false};
    int matchedGalleryIndex {-1};
    float score {0.0f};
    uint32_t inliers {0};
    bool templateUpdated {false};
};

class NTIDMilanMatcher final {
public:
    NTIDMilanMatcher();
    ~NTIDMilanMatcher();

    NTIDMilanMatcher(const NTIDMilanMatcher &) = delete;
    NTIDMilanMatcher &operator=(const NTIDMilanMatcher &) = delete;

    uint32_t recommendedEnrollSamples() const { return 12U; }

    bool enrollFrame(NTIDTemplateData &tmpl, const NTIDRawFrame &frame, NTIDQualityReport *qualityOut = nullptr) const;
    bool finalizeEnroll(NTIDTemplateData &tmpl) const;
    NTIDMatchResult matchFrame(const NTIDRawFrame &frame,
                               const std::vector<NTIDGalleryEntry> &gallery,
                               bool allowAdaptiveStudy,
                               NTIDQualityReport *qualityOut = nullptr) const;

    bool serializeTemplate(const NTIDTemplateData &tmpl, std::vector<uint8_t> &bytesOut) const;
    bool deserializeTemplate(const uint8_t *bytes, size_t len, NTIDTemplateData &tmplOut) const;

#ifdef DEBUG
    bool renderPreviewU8(const NTIDRawFrame &frame, std::vector<uint8_t> &imageOut) const;
#endif

private:
    struct RuntimeState;
    std::unique_ptr<RuntimeState> state_;
};

#endif
