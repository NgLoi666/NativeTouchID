//
// kern_acm.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "kern_acm.hpp"

#include <Headers/kern_api.hpp>
#include <Headers/kern_disasm.hpp>
#include <Headers/kern_mach.hpp>
#include <Headers/kern_util.hpp>
#include <string.h>

NativeTouchIDACM gNTIDACM;
NativeTouchIDACM::BiometryValidatorFn NativeTouchIDACM::origBiometryValidator = nullptr;

static const char *kAcmPaths[] {
    "/System/Library/Extensions/AppleCredentialManager.kext/Contents/MacOS/AppleCredentialManager",
};

static KernelPatcher::KextInfo kAcmKextInfo {
    "com.apple.driver.AppleCredentialManager",
    kAcmPaths,
    arrsize(kAcmPaths),
    {true},
    {},
    KernelPatcher::KextInfo::Unloaded,
};

static constexpr size_t kCredEntryStride = 0x30U;
static constexpr size_t kCredAddPermOffset = 0x20U;
static constexpr size_t kEnvMinStride = 0x40U;
static constexpr size_t kEnvMaxStride = 0xC0U;
static constexpr size_t kEnvGetPermOffset = 0x10U;
static constexpr size_t kEnvSetPermOffset = 0x18U;
static constexpr size_t kEnvFirstValidatorOffset = 0x20U;

static constexpr uint32_t kCredTypePasscode = 1U;
static constexpr uint32_t kCredTypeBiometry = 3U;
static constexpr uint32_t kCredTypeContinuity = 9U;
static constexpr uint32_t kCredTypeSecureIntent = 17U;

static constexpr uint32_t kEnvDFRPresent = 5U;
static constexpr uint32_t kEnvBiometryPresent = 6U;
static constexpr uint32_t kEnvBuiltinBiometry = 30U;

static constexpr uint64_t kKernelServiceMask = 0x0800000000000000ULL;
static constexpr uint64_t kTouchIDMask = 0x0000010000000000ULL;

static constexpr uint32_t kACMScopeContext = 1U;
static constexpr uint32_t kACMPropKeybagUUID = 0x064U;
static constexpr uint32_t kACMPropMatchFlags = 0x065U;
static constexpr uint32_t kACMPropIdentityUUID = 0x12cU;
static constexpr uint32_t kACMPropDBHash = 0x12dU;
static constexpr uint32_t kACMPropCatacombUUID = 0x12eU;

static constexpr size_t kMaxScanBytes = 0x90U;
static constexpr size_t kMaxInsnBytes = 15U;

struct EnvTableLayout {
    mach_vm_address_t tableAddr {0};
    size_t stride {0};
    size_t validatorOffset {0};
};

static bool inRange(mach_vm_address_t addr, mach_vm_address_t base, size_t size) {
    return size > 0 && addr >= base && addr < base + size;
}

static mach_vm_address_t findInternalCallee(mach_vm_address_t fnAddr, mach_vm_address_t base, size_t size) {
    if (!inRange(fnAddr, base, size))
        return 0;

    size_t off = 0;
    while (off < kMaxScanBytes && fnAddr + off + kMaxInsnBytes <= base + size) {
        hde64s hs {};
        size_t len = Disassembler::hdeDisasm(fnAddr + off, &hs);
        if (len == 0 || (hs.flags & F_ERROR))
            break;
        if (hs.opcode == 0xE8 && len == 5) {
            int32_t rel = static_cast<int32_t>(hs.imm.imm32);
            mach_vm_address_t target = fnAddr + off + len + static_cast<int64_t>(rel);
            if (rel != 0 && inRange(target, base, size))
                return target;
        }
        if (hs.opcode == 0xC3)
            break;
        off += len;
    }
    return 0;
}

static bool isValidCredTable(mach_vm_address_t tableAddr) {
    const auto *base = reinterpret_cast<const uint8_t *>(tableAddr);
    uint32_t t1 = *reinterpret_cast<const uint32_t *>(base + kCredTypePasscode * kCredEntryStride);
    uint32_t t3 = *reinterpret_cast<const uint32_t *>(base + kCredTypeBiometry * kCredEntryStride);
    uint32_t t9 = *reinterpret_cast<const uint32_t *>(base + kCredTypeContinuity * kCredEntryStride);
    uint32_t t17 = *reinterpret_cast<const uint32_t *>(base + kCredTypeSecureIntent * kCredEntryStride);
    uint64_t p3 = *reinterpret_cast<const uint64_t *>(base + kCredTypeBiometry * kCredEntryStride + kCredAddPermOffset);
    return t1 == kCredTypePasscode &&
           t3 == kCredTypeBiometry &&
           t9 == kCredTypeContinuity &&
           t17 == kCredTypeSecureIntent &&
           p3 != 0;
}

static bool probeEnvTable(mach_vm_address_t cand, mach_vm_address_t baseAddr, size_t imageSize, EnvTableLayout &out) {
    const auto *base = reinterpret_cast<const uint8_t *>(cand);
    for (size_t stride = kEnvMinStride; stride <= kEnvMaxStride; stride += sizeof(uint64_t)) {
        const size_t minTableSize = (kEnvBuiltinBiometry + 1U) * stride;
        if (imageSize < minTableSize || cand < baseAddr || cand > baseAddr + imageSize - minTableSize)
            continue;

        uint32_t e1 = *reinterpret_cast<const uint32_t *>(base + 1U * stride);
        uint32_t e2 = *reinterpret_cast<const uint32_t *>(base + 2U * stride);
        uint32_t e5 = *reinterpret_cast<const uint32_t *>(base + kEnvDFRPresent * stride);
        uint32_t e6 = *reinterpret_cast<const uint32_t *>(base + kEnvBiometryPresent * stride);
        uint32_t e30 = *reinterpret_cast<const uint32_t *>(base + kEnvBuiltinBiometry * stride);
        if (e1 != 1U || e2 != 2U || e5 != kEnvDFRPresent || e6 != kEnvBiometryPresent || e30 != kEnvBuiltinBiometry)
            continue;

        uint64_t getPerm6 =
            *reinterpret_cast<const uint64_t *>(base + kEnvBiometryPresent * stride + kEnvGetPermOffset);
        uint64_t setPerm6 =
            *reinterpret_cast<const uint64_t *>(base + kEnvBiometryPresent * stride + kEnvSetPermOffset);
        uint64_t getPerm30 =
            *reinterpret_cast<const uint64_t *>(base + kEnvBuiltinBiometry * stride + kEnvGetPermOffset);
        uint64_t setPerm30 =
            *reinterpret_cast<const uint64_t *>(base + kEnvBuiltinBiometry * stride + kEnvSetPermOffset);
        if (getPerm6 != ~0ULL || setPerm6 == 0 || getPerm30 != ~0ULL || setPerm30 == 0)
            continue;

        size_t hits = 0;
        size_t foundOffset = 0;
        for (size_t vOff = kEnvFirstValidatorOffset; vOff + sizeof(mach_vm_address_t) <= stride;
             vOff += sizeof(uint64_t)) {
            mach_vm_address_t v6 =
                *reinterpret_cast<const mach_vm_address_t *>(base + kEnvBiometryPresent * stride + vOff);
            mach_vm_address_t v30 =
                *reinterpret_cast<const mach_vm_address_t *>(base + kEnvBuiltinBiometry * stride + vOff);
            if (v6 != 0 &&
                v30 != 0 &&
                v6 != v30 &&
                inRange(v6, baseAddr, imageSize) &&
                inRange(v30, baseAddr, imageSize)) {
                foundOffset = vOff;
                hits++;
            }
        }
        if (hits == 1U) {
            out.tableAddr = cand;
            out.stride = stride;
            out.validatorOffset = foundOffset;
            return true;
        }
    }
    return false;
}

static mach_vm_address_t findCredTable(mach_vm_address_t fnAddr, mach_vm_address_t baseAddr, size_t imageSize) {
    const size_t minTableSize = (kCredTypeSecureIntent + 1U) * kCredEntryStride;
    if (!inRange(fnAddr, baseAddr, imageSize) || imageSize < minTableSize)
        return 0;

    size_t off = 0;
    while (off < kMaxScanBytes && fnAddr + off + kMaxInsnBytes <= baseAddr + imageSize) {
        hde64s hs {};
        size_t len = Disassembler::hdeDisasm(fnAddr + off, &hs);
        if (len == 0 || (hs.flags & F_ERROR))
            break;
        if (hs.opcode == 0x8D &&
            (hs.flags & F_MODRM) &&
            (hs.flags & F_DISP32) &&
            hs.modrm_mod == 0 &&
            hs.modrm_rm == 5) {
            int32_t disp = static_cast<int32_t>(hs.disp.disp32);
            mach_vm_address_t cand = fnAddr + off + len + static_cast<int64_t>(disp);
            if ((cand & 7U) == 0 &&
                cand >= baseAddr &&
                cand <= baseAddr + imageSize - minTableSize &&
                isValidCredTable(cand))
                return cand;
        }
        if (hs.opcode == 0xC3)
            break;
        off += len;
    }
    return 0;
}

static bool findEnvTable(mach_vm_address_t fnAddr, mach_vm_address_t baseAddr, size_t imageSize, EnvTableLayout &out) {
    if (!inRange(fnAddr, baseAddr, imageSize))
        return false;

    size_t off = 0;
    while (off < kMaxScanBytes && fnAddr + off + kMaxInsnBytes <= baseAddr + imageSize) {
        hde64s hs {};
        size_t len = Disassembler::hdeDisasm(fnAddr + off, &hs);
        if (len == 0 || (hs.flags & F_ERROR))
            break;
        if (hs.opcode == 0x8D &&
            (hs.flags & F_MODRM) &&
            (hs.flags & F_DISP32) &&
            hs.modrm_mod == 0 &&
            hs.modrm_rm == 5) {
            int32_t disp = static_cast<int32_t>(hs.disp.disp32);
            mach_vm_address_t cand = fnAddr + off + len + static_cast<int64_t>(disp);
            if ((cand & 7U) == 0 && probeEnvTable(cand, baseAddr, imageSize, out))
                return true;
        }
        if (hs.opcode == 0xC3)
            break;
        off += len;
    }
    return false;
}

void NativeTouchIDACM::init() {
    if (!lock)
        lock = IOLockAlloc();
    auto err = lilu.onKextLoad(&kAcmKextInfo, 1, onKextLoad, this);
    if (err != LiluAPI::Error::NoError)
        SYSLOG("acm", "failed to register ACM kext load callback: %d", err);
}

void NativeTouchIDACM::onKextLoad(
    void *user, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
    auto *self = static_cast<NativeTouchIDACM *>(user);
    if (self)
        self->processKext(patcher, index, address, size);
}

int32_t NativeTouchIDACM::validateBiometryPresent(
    uint64_t callerPerms, const void *oldVal, size_t oldSize, const void *newVal, size_t newSize) {
    BiometryValidatorFn orig = __atomic_load_n(&origBiometryValidator, __ATOMIC_ACQUIRE);
    if (!orig)
        return -1;
    // Stock ACM validator still expects kTouchIDMask even after env table allows kKernelServiceMask.
    if (callerPerms == kKernelServiceMask)
        callerPerms = kTouchIDMask;
    return orig(callerPerms, oldVal, oldSize, newVal, newSize);
}

bool NativeTouchIDACM::enableBiometryTables(mach_vm_address_t credGetPerms,
                                            mach_vm_address_t envGetEntitlement,
                                            mach_vm_address_t imageBase,
                                            size_t imageSize) {
    mach_vm_address_t credSlotFn = findInternalCallee(credGetPerms, imageBase, imageSize);
    mach_vm_address_t envSlotFn = findInternalCallee(envGetEntitlement, imageBase, imageSize);
    if (!credSlotFn || !envSlotFn) {
        SYSLOG("acm", "failed to locate ACM lookup helpers");
        return false;
    }

    mach_vm_address_t credTable = findCredTable(credSlotFn, imageBase, imageSize);
    EnvTableLayout env {};
    if (!credTable || !findEnvTable(envSlotFn, imageBase, imageSize, env)) {
        SYSLOG("acm", "failed to validate ACM metadata tables");
        return false;
    }

    auto *credAddPerm =
        reinterpret_cast<uint64_t *>(credTable + kCredTypeBiometry * kCredEntryStride + kCredAddPermOffset);
    auto *envBioPerm =
        reinterpret_cast<uint64_t *>(env.tableAddr + kEnvBiometryPresent * env.stride + kEnvSetPermOffset);
    auto *envBuiltinPerm =
        reinterpret_cast<uint64_t *>(env.tableAddr + kEnvBuiltinBiometry * env.stride + kEnvSetPermOffset);
    auto *envValidatorSlot =
        reinterpret_cast<BiometryValidatorFn *>(env.tableAddr + kEnvBiometryPresent * env.stride + env.validatorOffset);

    if (*envValidatorSlot == &NativeTouchIDACM::validateBiometryPresent) {
        if (lock) {
            IOLockLock(lock);
            tableEnabled = true;
            IOLockUnlock(lock);
        } else {
            tableEnabled = true;
        }
        return true;
    }

    if (MachInfo::setKernelWriting(true, KernelPatcher::kernelWriteLock) != KERN_SUCCESS) {
        SYSLOG("acm", "failed to acquire write window for ACM table update");
        return false;
    }

    // Save original pointer before swapping hook slot so concurrent callers never read null.
    __atomic_store_n(&origBiometryValidator, *envValidatorSlot, __ATOMIC_RELEASE);
    *credAddPerm |= kKernelServiceMask;
    *envBioPerm |= kKernelServiceMask;
    *envBuiltinPerm |= kKernelServiceMask;
    *envValidatorSlot = &NativeTouchIDACM::validateBiometryPresent;

    MachInfo::setKernelWriting(false, KernelPatcher::kernelWriteLock);
    if (lock) {
        IOLockLock(lock);
        tableEnabled = true;
        IOLockUnlock(lock);
    } else {
        tableEnabled = true;
    }
    DBGLOG("acm", "enabled biometry entries in ACM (envStride=0x%zx valOff=0x%zx)", env.stride, env.validatorOffset);
    return true;
}

void NativeTouchIDACM::processKext(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
    if (index != kAcmKextInfo.loadIndex || index == KernelPatcher::KextInfo::Unloaded)
        return;

    if (lock) {
        IOLockLock(lock);
        bool done = tableEnabled;
        IOLockUnlock(lock);
        if (done)
            return;
    } else if (tableEnabled) {
        return;
    }

    mach_vm_address_t symCredGetPerms = 0;
    mach_vm_address_t symEnvGetEntitlement = 0;
    TransportFn resolvedTransport = nullptr;
    SetBuiltinBiometryFn resolvedSetBuiltin = nullptr;
    SetBiometryAvailabilityFn resolvedSetAvail = nullptr;
    ContextCreateWithExternalFormFn resolvedCtxCreate = nullptr;
    ContextAddCredentialWithScopeFn resolvedCtxAddCred = nullptr;
    ContextDeleteFn resolvedCtxDelete = nullptr;
    CredentialCreateFn resolvedCredCreate = nullptr;
    CredentialSetPropertyFn resolvedCredSetProp = nullptr;
    CredentialDeleteFn resolvedCredDelete = nullptr;

    KernelPatcher::SolveRequest reqs[] {
        {"_Cred_GetPermissions", symCredGetPerms},
        {"_Env_GetRequiredClientEntitlementForSet", symEnvGetEntitlement},
        {"_ACMKernelTransport", resolvedTransport},
        {"_LibCall_ACMSecSetBuiltinBiometry", resolvedSetBuiltin},
        {"_LibCall_ACMSecSetBiometryAvailability", resolvedSetAvail},
        {"_LibCall_ACMContextCreateWithExternalForm", resolvedCtxCreate},
        {"_LibCall_ACMContexAddCredentialWithScope", resolvedCtxAddCred},
        {"_LibCall_ACMContextDelete", resolvedCtxDelete},
        {"_LibCall_ACMCredentialCreate", resolvedCredCreate},
        {"_LibCall_ACMCredentialSetProperty", resolvedCredSetProp},
        {"_LibCall_ACMCredentialDelete", resolvedCredDelete},
    };

    if (!patcher.solveMultiple(index, reqs, address, size)) {
        SYSLOG("acm", "failed to resolve required ACM symbols");
        return;
    }

    if (lock)
        IOLockLock(lock);
    transportFn = resolvedTransport;
    fnSetBuiltinBiometry = resolvedSetBuiltin;
    fnSetBiometryAvailability = resolvedSetAvail;
    fnContextCreateWithExternalForm = resolvedCtxCreate;
    fnContextAddCredentialWithScope = resolvedCtxAddCred;
    fnContextDelete = resolvedCtxDelete;
    fnCredentialCreate = resolvedCredCreate;
    fnCredentialSetProperty = resolvedCredSetProp;
    fnCredentialDelete = resolvedCredDelete;
    symbolsReady = true;
    if (lock)
        IOLockUnlock(lock);

    if (!enableBiometryTables(symCredGetPerms, symEnvGetEntitlement, address, size))
        return;
}

void NativeTouchIDACM::getStatusSnapshot(
    bool &tableOut, bool &symbolsOut, bool &biometryOut, uint32_t &grantsOut, uint32_t &lastErrOut) const {
    if (!lock) {
        tableOut = tableEnabled;
        symbolsOut = symbolsReady;
        biometryOut = biometryEnabled;
        grantsOut = matchGrantCount;
        lastErrOut = lastError;
        return;
    }
    IOLockLock(lock);
    tableOut = tableEnabled;
    symbolsOut = symbolsReady;
    biometryOut = biometryEnabled;
    grantsOut = matchGrantCount;
    lastErrOut = lastError;
    IOLockUnlock(lock);
}

IOReturn NativeTouchIDACM::setBiometryAvailability(uint8_t biometryType, bool available) {
    if (!lock)
        return kIOReturnNotReady;

    IOLockLock(lock);
    if (!symbolsReady || !tableEnabled) {
        IOLockUnlock(lock);
        return kIOReturnNotReady;
    }
    if (!available && !biometryEnabled) {
        IOLockUnlock(lock);
        return kIOReturnSuccess;
    }

    // 1 selects privileged kernel session UID inside ACMKernelTransport.
    uint8_t transportCtx = 1U;
    int32_t err = 0;

    if (available && !builtinConfigured) {
        err = fnSetBuiltinBiometry(transportFn, &transportCtx, biometryType);
        if (err == 0)
            builtinConfigured = true;
    }

    if (err == 0)
        err = fnSetBiometryAvailability(transportFn, &transportCtx, biometryType, available);

    lastError = static_cast<uint32_t>(err);
    if (err == 0)
        biometryEnabled = available;
    IOLockUnlock(lock);

    if (err != 0) {
        SYSLOG("acm", "setBiometryAvailability failed: %d", err);
        return kIOReturnError;
    }

    DBGLOG("acm", "setBiometryAvailability(type=%u, avail=%d) ok", biometryType, available ? 1 : 0);
    return kIOReturnSuccess;
}

IOReturn NativeTouchIDACM::grantMatchCredential(const NativeTouchIDMatchGrantIn &req) {
    if (!lock)
        return kIOReturnNotReady;
    if (req.acmContextLength == 0 || req.acmContextLength > NTID_MAX_ACM_CONTEXT_LEN)
        return kIOReturnBadArgument;

    IOLockLock(lock);
    if (!symbolsReady || !tableEnabled) {
        IOLockUnlock(lock);
        return kIOReturnNotReady;
    }
    uint8_t transportCtx = 1U;
    uint8_t logLevel = 0xFFU;

    void *ctx =
        fnContextCreateWithExternalForm(transportFn, &transportCtx, req.acmContext, req.acmContextLength, &logLevel, 0);
    if (!ctx) {
        lastError = 0xFFFFFFFFU;
        IOLockUnlock(lock);
        SYSLOG("acm", "ACMContextCreateWithExternalForm failed");
        return kIOReturnError;
    }

    void *cred = nullptr;
    int32_t err = fnCredentialCreate(kCredTypeBiometry, &cred);
    if (err == 0 && cred) {
        uint32_t flags = req.matchFlags ? req.matchFlags : 5U;
        err = fnCredentialSetProperty(cred, kACMPropMatchFlags, &flags, sizeof(flags));
        if (err == 0)
            err = fnCredentialSetProperty(cred, kACMPropIdentityUUID, req.identityUUID, NTID_UUID_LEN);
        if (err == 0)
            err = fnCredentialSetProperty(cred, kACMPropKeybagUUID, req.keybagUUID, NTID_UUID_LEN);
        if (err == 0)
            err = fnCredentialSetProperty(cred, kACMPropCatacombUUID, req.catacombUUID, NTID_UUID_LEN);
        if (err == 0)
            err = fnCredentialSetProperty(cred, kACMPropDBHash, req.dbHash, NTID_DB_HASH_LEN);
        if (err == 0)
            err = fnContextAddCredentialWithScope(transportFn, &transportCtx, ctx, cred, kACMScopeContext);
    }

    if (cred)
        fnCredentialDelete(cred);
    fnContextDelete(transportFn, &transportCtx, ctx, 0);

    lastError = static_cast<uint32_t>(err);
    if (err == 0)
        matchGrantCount++;
    IOLockUnlock(lock);

    if (err != 0) {
        SYSLOG("acm", "grantMatchCredential failed: %d", err);
        return kIOReturnError;
    }

    DBGLOG("acm", "granted biometry credential (count=%u)", matchGrantCount);
    return kIOReturnSuccess;
}
