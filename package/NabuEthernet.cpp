// SPDX-License-Identifier: BSD-2-Clause-Patent
// Xiaomi Pad 5 (nabu) macOS 27.3 en0 IOEthernetController / IO80211Controller bridge.
// Ported from UniXNU-sheng/package/ShengEthernet.cpp (en0 infrastructure Wi-Fi path).
//
// Exposes en0 as an IOEthernetController carrying IOClassNameOverride = "IO80211Controller"
// and NabuWifiInterface (IFNET_SUBFAMILY_WIFI, IOInterfaceName = "en0", IO80211InterfaceRole
// = "Infrastructure", NativeSandboxGrantProcess) with NabuWifiUserClient (IOServiceOpen type 0)
// and SIOCGA80211 / SIOCSA80211 forwarding into WifiNet.cpp -> NabuWifiWmi.cpp (WCN3990).
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/OSKextLib.h>
#include <pexpert/pexpert.h>
#include <kern/thread.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <net/kpi_interface.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-anon-enum-enum-conversion"
#define __PRIVATE_SPI__
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#pragma clang diagnostic pop

static_assert(sizeof(IOEthernetController) == NABU_ETHERNET_CONTROLLER_SIZE,
              "IOEthernetController size must match 26C5035r IONetworkingFamily");
static_assert(sizeof(IOEthernetInterface) == NABU_ETHERNET_INTERFACE_SIZE,
              "IOEthernetInterface size must match 26C5035r IONetworkingFamily");

extern kmod_info_t g_kernel_kmod_info;
extern "C" void nabu_ethernet_static_init(void) __asm__("__GLOBAL__sub_I_NabuEthernet.cpp");

// Probe state: 0 not run, 1 started, negative: failing step.
extern "C" volatile int nabu_ethernet_state = 0;

// Wi-Fi module callbacks registered once WCN3990 firmware + WMI-TLV are up (WifiNet.cpp).
static int (*volatile gWifiOutput)(mbuf_t) = nullptr;
static int (*volatile gWifiRequest)(unsigned long, void *) = nullptr;
static int (*volatile gWifiKernelRequest)(unsigned long, void *, void *, uint32_t) = nullptr;
static volatile bool gWifiLink = false;
static char gIfName[16] = "en0";

#define NABU_SIOCSA80211 0x802869c8UL   // _IOW('i', 200, struct apple80211req)
#define NABU_SIOCGA80211 0xc02869c9UL   // _IOWR('i', 201, struct apple80211req)

namespace {

// Matches NabuWifiWmi.cpp kDefaultLaaMac so en0 MAC and WCN3990 STA VDEV MAC are identical.
static const uint8_t kNabuWifiLaaMac[6] = {0x02u, 0x81u, 0x50u, 0x4eu, 0xabu, 0x01u};

void deriveAddress(uint8_t m[6]) {
    memcpy(m, kNabuWifiLaaMac, sizeof kNabuWifiLaaMac);
}

// Publish the Wi-Fi MAC into IODeviceTree 1:1 with UniXNU-sheng/package/WifiProbe.cpp
// so MobileGestalt (WifiAddressData) and airportd see a valid hardware address from boot.
void publishDtWifiMac(uint8_t m[6]) {
    int chosenOk = 0;
    int wlanOk = 0;
    if (IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane)) {
        if (!chosen->getProperty("mac-address-wifi0")) {
            chosenOk = chosen->setProperty("mac-address-wifi0", m, 6) ? 1 : 0;
        } else {
            chosenOk = 1;
        }
        chosen->release();
    }
    if (IORegistryEntry *wlan = IORegistryEntry::fromPath("/arm-io/wlan", gIODTPlane)) {
        if (!wlan->getProperty("local-mac-address")) {
            wlanOk = wlan->setProperty("local-mac-address", m, 6) ? 1 : 0;
        } else {
            wlanOk = 1;
        }
        wlan->release();
    }
    IOLog("NabuEthernet: published DT wifi mac (chosen=%d wlan=%d)\n", chosenOk, wlanOk);
}

}  // namespace

// IOServiceOpen(type 0) user client used by CoreWiFi / airportd / IO80211.framework on macOS 27.3.
// Methods (IOConnectCallStructMethod):
//   0  Apple80211 request: input {code(4), sent(4), data[0x3c00], apple80211req(40)}, output data or 4B scalar.
//   1  one byte (1): requests go through this connection.
//   5  one byte (0): events come through KEV socket on en0.
//   7  one byte (0): not a DriverKit driver.
class NabuWifiUserClient : public IOUserClient {
    OSDeclareDefaultStructors(NabuWifiUserClient)
    enum { kInputSize = 0x3c30, kRequestAt = 0x3c08, kDataAt = 8, kDataMax = 0x3c00 };
    bool administrator = false;
public:
    bool initWithTask(task_t owningTask, void *securityID, UInt32 type) override {
        if (!IOUserClient::initWithTask(owningTask, securityID, type)) return false;
        administrator = clientHasPrivilege(securityID, kIOClientPrivilegeAdministrator) == kIOReturnSuccess;
        return true;
    }
    IOReturn clientClose() override {
        terminate();
        return kIOReturnSuccess;
    }
    static IOReturn answerByte(IOExternalMethodArguments *args, uint8_t value) {
        if (!args->structureOutput || args->structureOutputSize < 1) return kIOReturnBadArgument;
        *static_cast<uint8_t *>(args->structureOutput) = value;
        args->structureOutputSize = 1;
        return kIOReturnSuccess;
    }
    IOReturn request(IOExternalMethodArguments *args) {
        int (*handler)(unsigned long, void *, void *, uint32_t) = gWifiKernelRequest;
        if (!handler) return ENXIO;
        uint8_t *input = static_cast<uint8_t *>(IOMallocData(kInputSize));
        if (!input) return kIOReturnNoMemory;
        IOReturn result = kIOReturnBadArgument;
        bool have = false;
        if (IOMemoryDescriptor *in = args->structureInputDescriptor) {
            if (in->getLength() == kInputSize && in->prepare() == kIOReturnSuccess) {
                have = in->readBytes(0, input, kInputSize) == kInputSize;
                in->complete();
            }
        } else if (args->structureInput && args->structureInputSize == kInputSize) {
            memcpy(input, args->structureInput, kInputSize);
            have = true;
        }
        if (have) {
            uint32_t code = 0, sent = 0, length = 0;
            memcpy(&code, input, 4);
            memcpy(&sent, input + 4, 4);
            memcpy(&length, input + kRequestAt + 24, 4);
            const bool set = (code == NABU_SIOCSA80211);
            const uint32_t room = args->structureOutputDescriptor
                                      ? args->structureOutputDescriptorSize
                                      : args->structureOutputSize;
            if (!length) {
                if (set) length = sent;
                else if (sent) length = sent < room ? sent : room;
                else if (room > 4) length = room < kDataMax ? room : static_cast<uint32_t>(kDataMax);
                memcpy(input + kRequestAt + 24, &length, 4);
            }
            if ((set || code == NABU_SIOCGA80211) && length <= kDataMax && sent <= kDataMax) {
                if (set && !administrator) {
                    result = kIOReturnNotPrivileged;
                } else {
                    if (sent < length) {
                        memset(input + kDataAt + sent, 0, length - sent);
                    }
                    result = static_cast<IOReturn>(
                        handler(code, input + kRequestAt, input + kDataAt, length));
                    if (!result && !set) {
                        uint32_t value = 0;
                        memcpy(&value, input + kRequestAt + 20, 4);
                        memcpy(&length, input + kRequestAt + 24, 4);
                        if (length > kDataMax) length = kDataMax;
                        const void *from = length ? static_cast<const void *>(input + kDataAt) : &value;
                        const uint32_t bytes = length ? length : 4;
                        if (IOMemoryDescriptor *out = args->structureOutputDescriptor) {
                            const uint32_t n = bytes < args->structureOutputDescriptorSize
                                                   ? bytes
                                                   : args->structureOutputDescriptorSize;
                            if (out->prepare() != kIOReturnSuccess) {
                                result = kIOReturnVMError;
                            } else {
                                if (out->writeBytes(0, from, n) != n) result = kIOReturnVMError;
                                else args->structureOutputDescriptorSize = n;
                                out->complete();
                            }
                        } else if (args->structureOutput) {
                            const uint32_t n = bytes < args->structureOutputSize
                                                   ? bytes
                                                   : args->structureOutputSize;
                            memcpy(args->structureOutput, from, n);
                            args->structureOutputSize = n;
                        }
                    }
                }
            }
        }
        IOFreeData(input, kInputSize);
        return result;
    }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *, OSObject *, void *) override {
        switch (selector) {
        case 0: return request(args);
        case 1: return answerByte(args, 1);
        case 5: return answerByte(args, 0);
        case 7: return answerByte(args, 0);
        default: return kIOReturnUnsupported;
        }
    }
};

OSDefineMetaClassAndStructors(NabuWifiUserClient, IOUserClient)

class NabuWifiInterface : public IOEthernetInterface {
    OSDeclareDefaultStructors(NabuWifiInterface)
public:
    const char *getNamePrefix() const override { return "en"; }
    SInt32 performCommand(IONetworkController *controller, unsigned long cmd,
                          void *arg0, void *arg1) override {
        if (cmd == NABU_SIOCSA80211 || cmd == NABU_SIOCGA80211) {
            int (*req)(unsigned long, void *) = gWifiRequest;
            if (!req || !arg1) return ENXIO;
            return req(cmd, arg1);
        }
        return IOEthernetInterface::performCommand(controller, cmd, arg0, arg1);
    }
    IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type,
                           IOUserClient **handler) override {
        if (type != 0) return IOEthernetInterface::newUserClient(owningTask, securityID, type, handler);
        if (!gWifiKernelRequest) return kIOReturnNotReady;
        NabuWifiUserClient *client = OSTypeAlloc(NabuWifiUserClient);
        if (!client || !client->initWithTask(owningTask, securityID, type)) {
            OSSafeReleaseNULL(client);
            return kIOReturnNoMemory;
        }
        if (!client->attach(this)) {
            client->release();
            return kIOReturnError;
        }
        if (!client->start(this)) {
            client->detach(this);
            client->release();
            return kIOReturnError;
        }
        *handler = client;
        return kIOReturnSuccess;
    }
    IOReturn attachToDataLinkLayer(IOOptionBits options, void *parameter) override {
        setInterfaceSubType(IFNET_SUBFAMILY_WIFI);
        const IOReturn result = IOEthernetInterface::attachToDataLinkLayer(options, parameter);
        if (result == kIOReturnSuccess) {
            char name[16] = {};
            snprintf(name, sizeof name, "%s%u", getNamePrefix(), getUnitNumber());
            strlcpy(gIfName, name, sizeof gIfName);
            setProperty("IOInterfaceName", name);
            IOLog("NabuEthernet: attachToDataLinkLayer -> %s\n", gIfName);
        }
        return result;
    }
};

OSDefineMetaClassAndStructors(NabuWifiInterface, IOEthernetInterface)

class NabuEthernet : public IOEthernetController {
    OSDeclareDefaultStructors(NabuEthernet)
    IOEthernetInterface *interface = nullptr;
    const IONetworkMedium *medium = nullptr;
    uint8_t address[6] = {};
public:
    bool enabled = false;
    uint64_t linkSpeedBps = 1000ULL * 1000 * 1000;

    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    // Prevent IOBSD wait deadlock while starting under IOResources.
    UInt32 getFeatures() const override { return kIONetworkFeatureNoBSDWait; }
    IONetworkInterface *createInterface() override {
        NabuWifiInterface *made = OSTypeAlloc(NabuWifiInterface);
        if (made && !made->init(this)) OSSafeReleaseNULL(made);
        return made;
    }
    IOReturn getHardwareAddress(IOEthernetAddress *out) override {
        if (!out) return kIOReturnBadArgument;
        memcpy(out->bytes, address, sizeof address);
        return kIOReturnSuccess;
    }
    IOReturn enable(IONetworkInterface *) override {
        enabled = true;
        link(!gWifiOutput || gWifiLink);
        return kIOReturnSuccess;
    }
    IOReturn disable(IONetworkInterface *) override {
        enabled = false;
        setLinkStatus(kIONetworkLinkValid, nullptr);
        return kIOReturnSuccess;
    }
    UInt32 outputPacket(mbuf_t packet, void *) override {
        int (*output)(mbuf_t) = gWifiOutput;
        if (output) return static_cast<UInt32>(output(packet));
        freePacket(packet);
        return ENOBUFS;
    }
    void link(bool up) {
        if (up) setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, medium, linkSpeedBps);
        else setLinkStatus(kIONetworkLinkValid, nullptr);
    }
    void updateSpeed(uint64_t bps) {
        const uint64_t clamped = bps > 1000ULL * 1000 * 1000 ? bps : 1000ULL * 1000 * 1000;
        if (clamped == linkSpeedBps) return;
        linkSpeedBps = clamped;
        if (enabled && gWifiLink) {
            setLinkStatus(kIONetworkLinkValid | kIONetworkLinkActive, medium, linkSpeedBps);
        }
    }
    ifnet_t bsdIfnet() const { return interface ? interface->getIfnet() : nullptr; }
    IOReturn setPromiscuousMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastMode(bool) override { return kIOReturnSuccess; }
    IOReturn setMulticastList(IOEthernetAddress *, UInt32) override { return kIOReturnSuccess; }
};

OSDefineMetaClassAndStructors(NabuEthernet, IOEthernetController)

static NabuEthernet *volatile gController = nullptr;

bool NabuEthernet::start(IOService *provider) {
    deriveAddress(address);
    if (!IOEthernetController::start(provider)) return false;
    publishDtWifiMac(address);

    OSDictionary *media = OSDictionary::withCapacity(1);
    IONetworkMedium *auto1g = IONetworkMedium::medium(
        IOMediumType(kIOMediumIEEE80211Auto), 1000ULL * 1000 * 1000);
    bool ok = media && auto1g && IONetworkMedium::addMedium(media, auto1g) &&
              publishMediumDictionary(media);
    medium = ok ? IONetworkMedium::getMediumWithType(getMediumDictionary(), auto1g->getType())
                : nullptr;
    OSSafeReleaseNULL(auto1g);
    OSSafeReleaseNULL(media);
    if (!ok || !medium || !setSelectedMedium(medium)) return false;

    setProperty("IOBuiltin", true);
    setProperty("IOClassNameOverride", "IO80211Controller");
    if (!attachInterface(reinterpret_cast<IONetworkInterface **>(&interface), false)) return false;
    interface->setProperty("IO80211InterfaceRole", "Infrastructure");
    interface->setProperty("NativeSandboxGrantProcess",
                           "airportd,sharingd,wifivelocityd,wifip2pd,rapportd");
    interface->registerService();
    IOLog("NabuEthernet: IO80211Controller published (%02x:%02x:%02x:%02x:%02x:%02x)\n",
          address[0], address[1], address[2], address[3], address[4], address[5]);
    return true;
}

void NabuEthernet::stop(IOService *provider) {
    if (interface) {
        detachInterface(interface);
        OSSafeReleaseNULL(interface);
    }
    IOEthernetController::stop(provider);
}

namespace {

void worker(void *, wait_result_t) {
    const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.iokit.IONetworkingFamily");
    if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {
        nabu_ethernet_state = -1;
        IOLog("NabuEthernet: IONetworkingFamily load failed (0x%x)\n", static_cast<unsigned>(loaded));
        thread_terminate(current_thread());
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        nabu_ethernet_state = -2;
        IOLog("NabuEthernet: preModLoad failed\n");
        thread_terminate(current_thread());
    }
    nabu_ethernet_static_init();
    if (OSMetaClass::postModLoad(handle)) {
        nabu_ethernet_state = -3;
        IOLog("NabuEthernet: postModLoad failed\n");
        thread_terminate(current_thread());
    }

    NabuEthernet *controller = OSTypeAlloc(NabuEthernet);
    IOService *parent = IOService::getResourceService();
    bool attached = false;
    if (!controller || !controller->init(nullptr) || !parent) nabu_ethernet_state = -4;
    else if (!(attached = controller->attach(parent))) nabu_ethernet_state = -5;
    else if (!controller->start(parent)) nabu_ethernet_state = -6;
    else {
        controller->registerService();
        controller->retain();
        gController = controller;
        nabu_ethernet_state = 1;
    }
    if (nabu_ethernet_state != 1) {
        if (attached) controller->detach(parent);
        IOLog("NabuEthernet: not started (%d)\n", nabu_ethernet_state);
    }
    OSSafeReleaseNULL(controller);
    thread_terminate(current_thread());
}

}  // namespace

extern "C" bool nabu_ethernet_wifi_attach(
    int (*output)(mbuf_t),
    int (*request)(unsigned long, void *),
    int (*kernelRequest)(unsigned long, void *, void *, uint32_t)) {
    NabuEthernet *controller = gController;
    if (!controller || !output) return false;
    gWifiLink = false;
    gWifiRequest = request;
    gWifiKernelRequest = kernelRequest;
    gWifiOutput = output;
    if (controller->enabled) controller->link(false);
    return true;
}

extern "C" void nabu_ethernet_wifi_link(bool up) {
    gWifiLink = up;
    NabuEthernet *controller = gController;
    if (controller && controller->enabled) controller->link(up);
}

extern "C" void nabu_ethernet_wifi_speed(uint64_t bps) {
    NabuEthernet *controller = gController;
    if (controller) controller->updateSpeed(bps);
}

extern "C" ifnet_t nabu_ethernet_ifnet(void) {
    NabuEthernet *controller = gController;
    return controller ? controller->bsdIfnet() : nullptr;
}

extern "C" void nabu_ethernet_ifname(char out[16]) {
    if (!out) return;
    strlcpy(out, gIfName, 16);
}

extern "C" void nabu_ethernet_probe(void) {
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("ethernet", &enabled, sizeof enabled) || enabled != 1) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
