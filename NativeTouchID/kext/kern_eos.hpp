//
// kern_eos.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef KERN_EOS_HPP
#define KERN_EOS_HPP

#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <stdint.h>

#include "NativeTouchIDShared.h"

class NativeTouchIDEOS {
public:
    void init();

    bool ensureCoprocessorProperty();
    IOReturn publishBridgeNub(IOService *provider, const NativeTouchIDEOSBridgeIn &config);
    IOReturn unpublishBridgeNub();

    bool isCoprocessorPropertySet() const;
    bool isNubPublished() const;
    void copyBridgeInterface(char *outBuf, size_t outSize) const;

private:
    IOLock *lock {nullptr};
    IOService *bridgeNub {nullptr};
    IOService *bridgeProvider {nullptr};
    char activeBsdName[NTID_IF_NAME_MAX] {};
    bool coprocessorPropertySet {false};
    bool nubPublished {false};
};

extern NativeTouchIDEOS gNTIDEOS;

#endif
