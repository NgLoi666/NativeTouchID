//
// kern_eos.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "kern_eos.hpp"

#include <Headers/kern_util.hpp>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <string.h>

NativeTouchIDEOS gNTIDEOS;

static constexpr uint32_t kEOSCoprocessorVersionT1 = 0x00010000U;
static constexpr uint32_t kIBridgeUSBProductID = 0x8600U;

static const char *kBridgePropKeys[] {
    "IOModel",
    "BSD Name",
    "IOInterfaceNamePrefix",
    "IOInterfaceUnit",
    "idProduct",
    "IOMACAddress",
};

static bool isValidShortCString(const char *str, size_t maxLen) {
    if (!str || str[0] == '\0')
        return false;
    for (size_t i = 0; i < maxLen; i++) {
        if (str[i] == '\0')
            return true;
    }
    return false;
}

static bool splitInterfaceName(const char *bsdName, char prefixOut[NTID_IF_NAME_MAX], uint32_t &unitOut) {
    if (!isValidShortCString(bsdName, NTID_IF_NAME_MAX))
        return false;
    size_t len = strlen(bsdName);
    size_t digitPos = len;
    while (digitPos > 0 && bsdName[digitPos - 1] >= '0' && bsdName[digitPos - 1] <= '9')
        digitPos--;
    if (digitPos == 0 || digitPos == len)
        return false;

    uint64_t unit = 0;
    for (size_t i = digitPos; i < len; i++) {
        unit = unit * 10U + static_cast<uint64_t>(bsdName[i] - '0');
        if (unit > 0xFFFFFFFFULL)
            return false;
    }
    memcpy(prefixOut, bsdName, digitPos);
    prefixOut[digitPos] = '\0';
    unitOut = static_cast<uint32_t>(unit);
    return true;
}

static bool setStringProp(OSDictionary *dict, const char *key, const char *value) {
    OSString *str = OSString::withCString(value);
    if (!str)
        return false;
    bool ok = dict->setObject(key, str);
    str->release();
    return ok;
}

static bool setNumberProp(OSDictionary *dict, const char *key, uint32_t value) {
    OSNumber *num = OSNumber::withNumber(value, 32);
    if (!num)
        return false;
    bool ok = dict->setObject(key, num);
    num->release();
    return ok;
}

static bool setDataProp(OSDictionary *dict, const char *key, const void *bytes, uint32_t length) {
    OSData *data = OSData::withBytes(bytes, length);
    if (!data)
        return false;
    bool ok = dict->setObject(key, data);
    data->release();
    return ok;
}

static OSDictionary *buildBridgeProperties(const char *bsdName,
                                           const char *ifPrefix,
                                           uint32_t ifUnit,
                                           const uint8_t mac[6]) {
    OSDictionary *props = OSDictionary::withCapacity(arrsize(kBridgePropKeys));
    if (!props)
        return nullptr;

    bool ok = setStringProp(props, "IOModel", "iBridge") &&
              setStringProp(props, "BSD Name", bsdName) &&
              setStringProp(props, "IOInterfaceNamePrefix", ifPrefix) &&
              setNumberProp(props, "IOInterfaceUnit", ifUnit) &&
              setNumberProp(props, "idProduct", kIBridgeUSBProductID) &&
              setDataProp(props, "IOMACAddress", mac, 6U);
    if (!ok) {
        props->release();
        return nullptr;
    }
    return props;
}

static IOService *allocateBridgeNode(OSDictionary *props) {
    OSObject *rawObj = OSMetaClass::allocClassWithName("AppleUSBNCMData");
    if (!rawObj) {
        OSReturn loadRet = OSKextLoadKextWithIdentifier("com.apple.driver.usb.cdc.ncm");
        if (loadRet == kOSReturnSuccess)
            rawObj = OSMetaClass::allocClassWithName("AppleUSBNCMData");
        else
            SYSLOG("eos", "failed to load com.apple.driver.usb.cdc.ncm: 0x%x", loadRet);
    }

    IOService *node = OSDynamicCast(IOService, rawObj);
    if (!node) {
        OSSafeReleaseNULL(rawObj);
        SYSLOG("eos", "failed to allocate AppleUSBNCMData bridge node");
        return nullptr;
    }
    if (!node->init(props)) {
        node->release();
        SYSLOG("eos", "failed to initialize AppleUSBNCMData bridge node");
        return nullptr;
    }
    node->setName("iBridge");
    return node;
}

void NativeTouchIDEOS::init() {
    if (!lock)
        lock = IOLockAlloc();
}

bool NativeTouchIDEOS::ensureCoprocessorProperty() {
    if (isCoprocessorPropertySet())
        return true;

    IORegistryEntry *platform = IORegistryEntry::fromPath("/efi/platform", gIODTPlane);
    if (!platform) {
        SYSLOG("eos", "failed to locate /efi/platform in IODeviceTree");
        return false;
    }

    OSObject *existing = platform->copyProperty("apple-coprocessor-version");
    if (existing) {
        OSData *existingData = OSDynamicCast(OSData, existing);
        uint32_t existingVal = 0;
        if (existingData && existingData->getLength() == sizeof(uint32_t))
            memcpy(&existingVal, existingData->getBytesNoCopy(), sizeof(uint32_t));
        existing->release();

        if (existingVal == kEOSCoprocessorVersionT1) {
            if (lock) {
                IOLockLock(lock);
                coprocessorPropertySet = true;
                IOLockUnlock(lock);
            } else {
                coprocessorPropertySet = true;
            }
            platform->release();
            return true;
        }
        if (existingVal != 0) {
            SYSLOG("eos", "leaving pre-existing apple-coprocessor-version 0x%x untouched", existingVal);
            platform->release();
            return false;
        }
    }

    uint32_t val = kEOSCoprocessorVersionT1;
    OSData *data = OSData::withBytes(&val, sizeof(val));
    if (!data) {
        platform->release();
        return false;
    }

    bool ok = platform->setProperty("apple-coprocessor-version", data);
    data->release();
    platform->release();

    if (!ok) {
        SYSLOG("eos", "failed to set apple-coprocessor-version property");
        return false;
    }

    if (lock) {
        IOLockLock(lock);
        coprocessorPropertySet = true;
        IOLockUnlock(lock);
    } else {
        coprocessorPropertySet = true;
    }
    DBGLOG("eos", "published T1 EOS coprocessor version");
    return true;
}

IOReturn NativeTouchIDEOS::publishBridgeNub(IOService *provider, const NativeTouchIDEOSBridgeIn &config) {
    if (!provider || !lock)
        return kIOReturnBadArgument;

    char ifPrefix[NTID_IF_NAME_MAX] {};
    uint32_t ifUnit = 0;
    if (!splitInterfaceName(config.bsdName, ifPrefix, ifUnit))
        return kIOReturnBadArgument;

    ensureCoprocessorProperty();

    OSDictionary *props = buildBridgeProperties(config.bsdName, ifPrefix, ifUnit, config.macAddress);
    if (!props)
        return kIOReturnNoMemory;

    IOLockLock(lock);
    IOService *node = bridgeNub;
    if (node)
        node->retain();
    IOLockUnlock(lock);

    bool newlyAllocated = false;
    if (!node) {
        node = allocateBridgeNode(props);
        if (!node) {
            props->release();
            return kIOReturnError;
        }
        newlyAllocated = true;
    } else {
        for (const char *key : kBridgePropKeys) {
            if (OSObject *val = props->getObject(key))
                node->setProperty(key, val);
        }
    }
    props->release();

    // EmbeddedOSSupportHost looks up an AppleUSBNCMData node for iBridge.
    // This stub never runs start(), so detach and reuse it across restarts instead of terminating.
    if (node->getProvider() != provider) {
        if (!node->attach(provider)) {
            node->release();
            SYSLOG("eos", "failed to attach AppleUSBNCMData bridge node");
            return kIOReturnError;
        }
        node->registerService();
    }

    IOLockLock(lock);
    if (newlyAllocated && !bridgeNub) {
        bridgeNub = node;
        node = nullptr;
    }
    bridgeProvider = provider;
    nubPublished = true;
    strlcpy(activeBsdName, config.bsdName, sizeof(activeBsdName));
    IOLockUnlock(lock);

    OSSafeReleaseNULL(node);
    DBGLOG("eos", "published iBridge EOS node for interface %s", config.bsdName);
    return kIOReturnSuccess;
}

IOReturn NativeTouchIDEOS::unpublishBridgeNub() {
    if (!lock)
        return kIOReturnNotReady;

    IOService *node = nullptr;
    IOService *prov = nullptr;
    bool wasPublished = false;

    IOLockLock(lock);
    node = bridgeNub;
    prov = bridgeProvider;
    wasPublished = nubPublished;
    if (node)
        node->retain();
    bridgeProvider = nullptr;
    nubPublished = false;
    memset(activeBsdName, 0, sizeof(activeBsdName));
    IOLockUnlock(lock);

    if (node && wasPublished) {
        node->removeProperty("IOModel");
        node->removeProperty("BSD Name");
        node->removeProperty("IOInterfaceNamePrefix");
        node->removeProperty("IOInterfaceUnit");
        if (prov && node->getProvider() == prov)
            node->detach(prov);
        DBGLOG("eos", "unpublished iBridge EOS node");
    }
    OSSafeReleaseNULL(node);
    return kIOReturnSuccess;
}

bool NativeTouchIDEOS::isCoprocessorPropertySet() const {
    if (!lock)
        return coprocessorPropertySet;
    IOLockLock(lock);
    bool set = coprocessorPropertySet;
    IOLockUnlock(lock);
    return set;
}

bool NativeTouchIDEOS::isNubPublished() const {
    if (!lock)
        return false;
    IOLockLock(lock);
    bool published = nubPublished;
    IOLockUnlock(lock);
    return published;
}

void NativeTouchIDEOS::copyBridgeInterface(char *outBuf, size_t outSize) const {
    if (!outBuf || outSize == 0)
        return;
    outBuf[0] = '\0';
    if (!lock)
        return;
    IOLockLock(lock);
    strlcpy(outBuf, activeBsdName, outSize);
    IOLockUnlock(lock);
}
