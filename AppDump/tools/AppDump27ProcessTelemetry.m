#import "AppDump27ProcessTelemetry.h"

#import <objc/message.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <mach/mach_time.h>
#import <string.h>

// Userspace process telemetry for AppDump27.
//
// The process table comes from a MetricMeasurement performance-trace stackshot.
// The stackshot's kcdata layout is described by Apple's public XNU headers
// (libkdd/kcdata.h). Live per-process metrics use the private MXM metrics API;
// no kernel memory is read or written by this file.
//
// Based on research from SysMetricMeasurement by abooodix0:
// https://github.com/abooodix0/SysMetricMeasurement

NSErrorDomain const AppDump27ProcessTelemetryErrorDomain =
    @"AppDump27ProcessTelemetryErrorDomain";

static NSError *CNTelemetryError(AppDump27ProcessTelemetryError code,
                                 NSString *description)
{
    return [NSError errorWithDomain:AppDump27ProcessTelemetryErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: description}];
}

#pragma mark - Public model storage

@interface AppDump27ProcessThread ()
@property (nonatomic, readwrite) uint64_t threadID;
@property (nonatomic, copy, readwrite, nullable) NSString *name;
@property (nonatomic, readwrite) uint64_t waitEvent;
@property (nonatomic, readwrite) uint64_t totalSystemCalls;
@property (nonatomic, readwrite) uint64_t userTimeTicks;
@property (nonatomic, readwrite) uint64_t systemTimeTicks;
@property (nonatomic, readwrite) uint32_t state;
@property (nonatomic, readwrite) int16_t basePriority;
@property (nonatomic, readwrite) int16_t scheduledPriority;
@property (nonatomic, readwrite) uint8_t effectiveQoS;
@property (nonatomic, readwrite) uint8_t requestedQoS;
@property (nonatomic, readwrite) uint8_t requestedQoSOverride;
@property (nonatomic, readwrite) uint8_t ioTier;
@property (nonatomic, readwrite) BOOL sawSnapshot;
@end

@implementation AppDump27ProcessThread
@end

@interface AppDump27ProcessIO ()
@property (nonatomic, readwrite) uint64_t diskReadsCount, diskReadsBytes;
@property (nonatomic, readwrite) uint64_t diskWritesCount, diskWritesBytes;
@property (nonatomic, copy, readwrite) NSArray<NSNumber *> *priorityCounts;
@property (nonatomic, copy, readwrite) NSArray<NSNumber *> *priorityBytes;
@property (nonatomic, readwrite) uint64_t pagingCount, pagingBytes;
@property (nonatomic, readwrite) uint64_t nonPagingCount, nonPagingBytes;
@property (nonatomic, readwrite) uint64_t dataCount, dataBytes;
@property (nonatomic, readwrite) uint64_t metadataCount, metadataBytes;
@end

@implementation AppDump27ProcessIO
- (instancetype)init
{
    self = [super init];
    if (self) {
        _priorityCounts = @[];
        _priorityBytes = @[];
    }
    return self;
}
@end

@interface AppDump27ProcessInfo ()
@property (nonatomic, readwrite) uint64_t uniquePID;
@property (nonatomic, readwrite) int32_t pid;
@property (nonatomic, readwrite) int32_t parentPID;
@property (nonatomic, readwrite) uint32_t uid;
@property (nonatomic, readwrite) uint32_t gid;
@property (nonatomic, copy, readwrite) NSString *name;
@property (nonatomic, copy, readwrite, nullable) NSString *executablePath;
@property (nonatomic, copy, readwrite, nullable) NSUUID *executableUUID;
@property (nonatomic, readwrite) uint64_t startTimeSeconds;
@property (nonatomic, readwrite) uint64_t footprintBytes;
@property (nonatomic, readwrite) uint64_t maximumResidentBytes;
@property (nonatomic, readwrite) uint32_t suspendCount;
@property (nonatomic, readwrite) uint32_t faults;
@property (nonatomic, readwrite) uint32_t pageIns;
@property (nonatomic, readwrite) uint32_t cowFaults;
@property (nonatomic, readwrite) BOOL wasThrottled;
@property (nonatomic, readwrite) BOOL didThrottle;
@property (nonatomic, readwrite) uint32_t latencyQoS;
@property (nonatomic, readwrite) uint64_t terminatedUserTimeTicks;
@property (nonatomic, readwrite) uint64_t snapshotTicks;
@property (nonatomic, readwrite) uint64_t terminatedSystemTimeTicks;
@property (nonatomic, copy, readwrite) NSArray<AppDump27ProcessThread *> *threads;
@property (nonatomic, strong, readwrite, nullable) AppDump27ProcessIO *io;
@property (nonatomic, readwrite) BOOL sawSnapshot;
@end

@implementation AppDump27ProcessInfo
- (instancetype)init
{
    self = [super init];
    if (self) {
        _parentPID = -1;
        _name = @"";
        _threads = @[];
    }
    return self;
}

- (NSUInteger)threadCount
{
    return self.threads.count;
}

- (uint64_t)userTimeTicks
{
    uint64_t total = self.terminatedUserTimeTicks;
    for (AppDump27ProcessThread *thread in self.threads) {
        total += thread.userTimeTicks;
    }
    return total;
}

- (uint64_t)systemTimeTicks
{
    uint64_t total = self.terminatedSystemTimeTicks;
    for (AppDump27ProcessThread *thread in self.threads) {
        total += thread.systemTimeTicks;
    }
    return total;
}

- (NSString *)displayName
{
    if (self.name.length) return self.name;
    return [NSString stringWithFormat:@"(pid %d)", self.pid];
}
@end

@interface AppDump27ProcessTrace ()
@property (nonatomic, readwrite) NSDate *capturedAt;
@property (nonatomic, readwrite) NSArray<AppDump27ProcessInfo *> *processes;
@property (nonatomic, copy, readwrite, nullable) NSString *tracePath;
@end

@implementation AppDump27ProcessTrace
@end

@interface AppDump27ProcessMetricSample ()
@property (nonatomic, copy, readwrite) NSString *tag;
@property (nonatomic, copy, readwrite) NSString *displayName;
@property (nonatomic, readwrite) double value;
@property (nonatomic, copy, readwrite) NSString *unit;
@property (nonatomic, readwrite) BOOL cumulative;
@end

@implementation AppDump27ProcessMetricSample
@end

@interface AppDump27ProcessMetricSection ()
@property (nonatomic, copy, readwrite) NSString *identifier;
@property (nonatomic, copy, readwrite) NSString *title;
@property (nonatomic, copy, readwrite) NSArray<AppDump27ProcessMetricSample *> *samples;
@end

@implementation AppDump27ProcessMetricSection
@end

NSDictionary<NSNumber *, NSNumber *> *AppDump27ProcessCPUPercent(
    NSArray<AppDump27ProcessInfo *> *previous, NSArray<AppDump27ProcessInfo *> *current)
{
    NSMutableDictionary<NSNumber *, AppDump27ProcessInfo *> *old = [NSMutableDictionary dictionary];
    for (AppDump27ProcessInfo *process in previous) old[@(process.uniquePID)] = process;
    NSMutableDictionary<NSNumber *, NSNumber *> *out = [NSMutableDictionary dictionary];
    for (AppDump27ProcessInfo *process in current) {
        AppDump27ProcessInfo *before = old[@(process.uniquePID)];
        if (!before || !before.snapshotTicks || process.snapshotTicks <= before.snapshotTicks) continue;
        const uint64_t used = process.userTimeTicks + process.systemTimeTicks;
        const uint64_t usedBefore = before.userTimeTicks + before.systemTimeTicks;
        out[@(process.uniquePID)] = used <= usedBefore ? @0.0
            : @(100.0 * (double)(used - usedBefore) / (double)(process.snapshotTicks - before.snapshotTicks));
    }
    return out;
}

#pragma mark - System usage

@interface AppDump27SystemUsageSampler () {
    uint64_t _previousUser;
    uint64_t _previousSystem;
    uint64_t _previousIdle;
    uint64_t _previousNice;
    BOOL _havePrevious;
}
@end

@implementation AppDump27SystemUsageSampler

- (AppDump27SystemUsage)sample
{
    AppDump27SystemUsage usage = {0, 0, NO};
    const uint64_t physical = (uint64_t)NSProcessInfo.processInfo.physicalMemory;

    @synchronized(self) {
        mach_port_t host = mach_host_self();
        if (host == MACH_PORT_NULL) return usage;

        vm_statistics64_data_t vm = {0};
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        kern_return_t kr = host_statistics64(host, HOST_VM_INFO64,
                                             (host_info64_t)&vm, &count);
        vm_size_t pageSize = 0;
        if (kr == KERN_SUCCESS && host_page_size(host, &pageSize) == KERN_SUCCESS) {
            uint64_t freeBytes = (uint64_t)vm.free_count * (uint64_t)pageSize;
            usage.usedMemoryBytes = physical > freeBytes ? physical - freeBytes : 0;
        }

        // Per core, never host_statistics(HOST_CPU_LOAD_INFO): while Terminus is
        // open, that call's kernel cache points at whatever AppDump27 read last.
        // Once that memory is freed, the call panics (iPhone 17 Pro Max).
        natural_t cores = 0;
        processor_info_array_t info = NULL;
        mach_msg_type_number_t infoCount = 0;
        kr = host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &cores, &info, &infoCount);
        if (kr == KERN_SUCCESS && info) {
            uint64_t user = 0, system = 0, idle = 0, nice = 0;
            const processor_cpu_load_info_t load = (processor_cpu_load_info_t)info;
            for (natural_t i = 0; i < cores && (i + 1) * CPU_STATE_MAX <= infoCount; i++) {
                user += load[i].cpu_ticks[CPU_STATE_USER];
                system += load[i].cpu_ticks[CPU_STATE_SYSTEM];
                idle += load[i].cpu_ticks[CPU_STATE_IDLE];
                nice += load[i].cpu_ticks[CPU_STATE_NICE];
            }
            vm_deallocate(mach_task_self(), (vm_address_t)info, infoCount * sizeof(*info));
            if (_havePrevious) {
                uint64_t busy = (user - _previousUser) +
                                (system - _previousSystem) +
                                (nice - _previousNice);
                uint64_t total = busy + (idle - _previousIdle);
                if (total > 0) {
                    usage.cpuFraction = (double)busy / (double)total;
                    usage.haveCPU = YES;
                }
            }
            _previousUser = user;
            _previousSystem = system;
            _previousIdle = idle;
            _previousNice = nice;
            _havePrevious = YES;
        }
        mach_port_deallocate(mach_task_self(), host);
    }
    return usage;
}

@end

#pragma mark - kcdata stackshot

static const uint8_t CNStackshotMagic[4] = {0x07, 0x58, 0xa2, 0x59};

enum {
    CNKCDataContainerBegin = 0x13,
    CNKCDataContainerEnd = 0x14,
    CNKCDataArrayFirst = 0x20,
    CNKCDataArrayLast = 0x2f,
    CNKCDataLibraryLoadInfo64 = 0x31,
    CNKCDataMachAbsoluteTime = 0x33,
    CNKCDataBufferEnd = 0xF19158ED,
    CNKCDataBufferBeginStackshot = 0x59A25807,
    CNKCDataStackshotTask = 0x903,
    CNKCDataStackshotThread = 0x904,
    CNKCDataStackshotTaskSnapshot = 0x905,
    CNKCDataStackshotThreadSnapshot = 0x906,
    CNKCDataStackshotThreadName = 0x909,
};

@interface CNKFrame : NSObject
@property (nonatomic) uint32_t containerType;
@property (nonatomic) uint64_t containerID;
@property (nonatomic, strong, nullable) AppDump27ProcessInfo *task;
@property (nonatomic, strong, nullable) AppDump27ProcessThread *thread;
@end

@implementation CNKFrame
@end

typedef struct {
    uint32_t type;
    uint32_t size;
    uint64_t flags;
} CNKItem;

static BOOL CNReadU64(const uint8_t *bytes, NSUInteger length,
                      NSUInteger offset, uint64_t *value)
{
    if (offset > length || length - offset < 8) return NO;
    uint64_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    if (value) *value = v;
    return YES;
}

static BOOL CNReadU32(const uint8_t *bytes, NSUInteger length,
                      NSUInteger offset, uint32_t *value)
{
    if (offset > length || length - offset < 4) return NO;
    uint32_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    if (value) *value = v;
    return YES;
}

static uint32_t CNU32(const uint8_t *bytes, NSUInteger offset)
{
    uint32_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    return v;
}

static uint64_t CNU64(const uint8_t *bytes, NSUInteger offset)
{
    uint64_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    return v;
}

static int32_t CNS32(const uint8_t *bytes, NSUInteger offset)
{
    int32_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    return v;
}

static int16_t CNS16(const uint8_t *bytes, NSUInteger offset)
{
    int16_t v = 0;
    memcpy(&v, bytes + offset, sizeof(v));
    return v;
}

static BOOL CNReadItem(const uint8_t *bytes, NSUInteger length,
                       NSUInteger offset, CNKItem *item)
{
    if (offset > length || length - offset < sizeof(uint64_t) * 2) return NO;
    item->type = CNU32(bytes, offset);
    item->size = CNU32(bytes, offset + 4);
    item->flags = CNU64(bytes, offset + 8);
    if (item->type == CNKCDataBufferBeginStackshot) return YES;
    if (item->size > length - offset - 16) return NO;
    return YES;
}

static NSString *CNNameFromBytes(const uint8_t *bytes, NSUInteger available,
                                 NSUInteger offset)
{
    if (!bytes || offset >= available) return @"";
    const uint8_t *p = bytes + offset;
    NSUInteger max = available - offset;
    if (max > 32) max = 32;
    const uint8_t *nul = memchr(p, 0, max);
    NSUInteger len = nul ? (NSUInteger)(nul - p) : max;
    if (len == 0) return @"";
    NSString *s = [[NSString alloc] initWithBytes:p
                                           length:len
                                         encoding:NSUTF8StringEncoding];
    return s ?: @"";
}

static BOOL CNFindMagicOffsets(NSData *data, NSArray<NSNumber *> **outPositions)
{
    NSData *magic = [NSData dataWithBytes:CNStackshotMagic length:sizeof(CNStackshotMagic)];
    NSMutableArray<NSNumber *> *positions = [NSMutableArray array];
    NSUInteger cursor = 0;
    while (cursor + magic.length <= data.length && positions.count < 16) {
        NSRange search = NSMakeRange(cursor, data.length - cursor);
        NSRange found = [data rangeOfData:magic options:0 range:search];
        if (found.location == NSNotFound) break;
        [positions addObject:@(found.location)];
        cursor = found.location + 1;
    }
    if (outPositions) *outPositions = positions;
    return positions.count > 0;
}

static void CNCollectExecutablePaths(id object,
                                    NSMutableDictionary<NSUUID *, NSString *> *paths,
                                    NSUInteger depth)
{
    if (!object || depth > 32) return;
    if ([object isKindOfClass:NSDictionary.class]) {
        NSDictionary *dict = object;
        NSString *path = [dict[@"Path"] isKindOfClass:NSString.class]
            ? dict[@"Path"] : nil;
        NSDictionary *images = [dict[@"Images"] isKindOfClass:NSDictionary.class]
            ? dict[@"Images"] : nil;
        if (path.length && images.count) {
            for (id image in images.allValues) {
                if (![image isKindOfClass:NSDictionary.class]) continue;
                NSString *uuidString = image[@"UUID_String"];
                if (![uuidString isKindOfClass:NSString.class]) continue;
                NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:uuidString];
                if (uuid) paths[uuid] = path;
            }
        }
        for (id value in dict.allValues) {
            CNCollectExecutablePaths(value, paths, depth + 1);
        }
    } else if ([object isKindOfClass:NSArray.class]) {
        for (id value in object) {
            CNCollectExecutablePaths(value, paths, depth + 1);
        }
    }
}

static NSDictionary<NSUUID *, NSString *> *
CNExecutablePathMap(NSData *data)
{
    NSMutableDictionary<NSUUID *, NSString *> *paths = [NSMutableDictionary dictionary];
    NSData *magic = [NSData dataWithBytes:"bplist00" length:8];
    const uint8_t *bytes = data.bytes;
    NSUInteger cursor = 0;
    NSUInteger inspected = 0;
    while (cursor + 8 <= data.length && inspected < 256) {
        NSRange search = NSMakeRange(cursor, data.length - cursor);
        NSRange found = [data rangeOfData:magic options:0 range:search];
        if (found.location == NSNotFound) break;
        ++inspected;
        if (found.location >= 8) {
            uint64_t plistLength = CNU64(bytes, found.location - 8);
            if (plistLength >= 8 &&
                plistLength <= data.length - found.location) {
                NSData *plist = [data subdataWithRange:
                    NSMakeRange(found.location, (NSUInteger)plistLength)];
                id root = [NSPropertyListSerialization
                    propertyListWithData:plist
                                 options:0
                                  format:NULL
                                   error:NULL];
                if (root) CNCollectExecutablePaths(root, paths, 0);
            }
        }
        cursor = found.location + 8;
    }
    return paths;
}

static AppDump27ProcessInfo *CNCurrentTask(NSArray<CNKFrame *> *stack)
{
    for (NSInteger i = (NSInteger)stack.count - 1; i >= 0; --i) {
        if (stack[(NSUInteger)i].task) return stack[(NSUInteger)i].task;
    }
    return nil;
}

static AppDump27ProcessThread *CNTopThread(NSArray<CNKFrame *> *stack)
{
    if (!stack.count) return nil;
    return stack.lastObject.thread;
}

static BOOL CNParseTaskSnapshot(const uint8_t *payload, uint32_t payloadSize,
                                CNKItem item, AppDump27ProcessInfo *task)
{
    uint32_t padding = (uint32_t)(item.flags & 0x0f);
    uint32_t actual = payloadSize >= padding ? payloadSize - padding : payloadSize;
    if (actual < 120) return NO;

    task.sawSnapshot = YES;
    task.uniquePID = CNU64(payload, 0);
    task.terminatedUserTimeTicks = CNU64(payload, 16);
    task.terminatedSystemTimeTicks = CNU64(payload, 24);
    task.startTimeSeconds = CNU64(payload, 32);
    task.footprintBytes = CNU64(payload, 40);
    task.maximumResidentBytes = CNU64(payload, 48);
    task.suspendCount = CNU32(payload, 56);
    task.faults = CNU32(payload, 60);
    task.pageIns = CNU32(payload, 64);
    task.cowFaults = CNU32(payload, 68);
    task.wasThrottled = CNU32(payload, 72) != 0;
    task.didThrottle = CNU32(payload, 76) != 0;
    task.latencyQoS = CNU32(payload, 80);
    task.pid = CNS32(payload, 84);
    task.name = CNNameFromBytes(payload, actual, 88);
    if (actual >= 124) task.uid = CNU32(payload, 120);
    if (actual >= 128) task.gid = CNU32(payload, 124);
    if (actual >= 132) {
        int32_t parent = CNS32(payload, 128);
        if (parent >= 0 && parent <= 2000000) task.parentPID = parent;
    }
    return YES;
}

static BOOL CNParseThreadSnapshot(const uint8_t *payload, uint32_t payloadSize,
                                  CNKItem item, AppDump27ProcessThread *thread)
{
    uint32_t padding = (uint32_t)(item.flags & 0x0f);
    uint32_t actual = payloadSize >= padding ? payloadSize - padding : payloadSize;
    if (actual < 104) return NO;

    thread.sawSnapshot = YES;
    uint64_t threadID = CNU64(payload, 0);
    if (threadID) thread.threadID = threadID;
    thread.waitEvent = CNU64(payload, 8);
    thread.totalSystemCalls = CNU64(payload, 24);
    thread.userTimeTicks = CNU64(payload, 48);
    thread.systemTimeTicks = CNU64(payload, 56);
    thread.state = CNU32(payload, 88);
    thread.basePriority = CNS16(payload, 96);
    thread.scheduledPriority = CNS16(payload, 98);
    thread.effectiveQoS = payload[100];
    thread.requestedQoS = payload[101];
    thread.requestedQoSOverride = payload[102];
    thread.ioTier = payload[103];
    return YES;
}

static AppDump27ProcessIO *CNParseIOStatistics(const uint8_t *payload,
                                              uint32_t actual)
{
    if (actual < 160) return nil;
    AppDump27ProcessIO *io = [AppDump27ProcessIO new];
    io.diskReadsCount = CNU64(payload, 0);
    io.diskReadsBytes = CNU64(payload, 8);
    io.diskWritesCount = CNU64(payload, 16);
    io.diskWritesBytes = CNU64(payload, 24);
    NSMutableArray<NSNumber *> *counts = [NSMutableArray arrayWithCapacity:4];
    NSMutableArray<NSNumber *> *sizes = [NSMutableArray arrayWithCapacity:4];
    for (NSUInteger i = 0; i < 4; ++i) {
        [counts addObject:@(CNU64(payload, 32 + i * 8))];
        [sizes addObject:@(CNU64(payload, 64 + i * 8))];
    }
    io.priorityCounts = counts;
    io.priorityBytes = sizes;
    io.pagingCount = CNU64(payload, 96);
    io.pagingBytes = CNU64(payload, 104);
    io.nonPagingCount = CNU64(payload, 112);
    io.nonPagingBytes = CNU64(payload, 120);
    io.dataCount = CNU64(payload, 128);
    io.dataBytes = CNU64(payload, 136);
    io.metadataCount = CNU64(payload, 144);
    io.metadataBytes = CNU64(payload, 152);
    return io;
}

static NSArray<AppDump27ProcessInfo *> *
CNParseStackshot(NSData *data, NSUInteger start, NSError **error)
{
    const uint8_t *bytes = data.bytes;
    NSUInteger length = data.length;
    if (start > length) {
        if (error) *error = CNTelemetryError(AppDump27ProcessTelemetryErrorNoTrace,
                                             @"Trace start is outside the file.");
        return nil;
    }

    NSMutableArray<CNKFrame *> *stack = [NSMutableArray array];
    NSMutableArray<AppDump27ProcessInfo *> *processes = [NSMutableArray array];
    NSUInteger offset = start;
    uint64_t snapshotTicks = 0;
    BOOL sawEnd = NO;

    while (offset + 16 <= length) {
        CNKItem item;
        if (!CNReadItem(bytes, length, offset, &item)) {
            if (error) *error = CNTelemetryError(
                AppDump27ProcessTelemetryErrorMalformedTrace,
                @"Malformed kcdata chunk header.");
            return nil;
        }
        if (stack.count == 0 && item.type == CNKCDataBufferBeginStackshot) {
            // The kcdata buffer-begin header is 16 bytes; chunks follow it.
            offset += 16;
            continue;
        }

        NSUInteger payloadOffset = offset + 16;
        const uint8_t *payload = bytes + payloadOffset;

        if (item.type == CNKCDataBufferEnd) {
            sawEnd = YES;
            offset = payloadOffset + item.size;
            break;
        }

        if (item.type == CNKCDataContainerBegin) {
            if (item.size < 4) {
                if (error) *error = CNTelemetryError(
                    AppDump27ProcessTelemetryErrorMalformedTrace,
                    @"Truncated kcdata container header.");
                return nil;
            }
            CNKFrame *frame = [CNKFrame new];
            frame.containerType = CNU32(payload, 0);
            frame.containerID = item.flags;
            if (frame.containerType == CNKCDataStackshotTask) {
                frame.task = [AppDump27ProcessInfo new];
                frame.task.uniquePID = item.flags;
            } else if (frame.containerType == CNKCDataStackshotThread) {
                frame.thread = [AppDump27ProcessThread new];
                frame.thread.threadID = item.flags;
            }
            [stack addObject:frame];
        } else if (item.type == CNKCDataContainerEnd) {
            if (stack.count == 0) {
                if (error) *error = CNTelemetryError(
                    AppDump27ProcessTelemetryErrorMalformedTrace,
                    @"Unmatched kcdata container end.");
                return nil;
            }
            CNKFrame *frame = stack.lastObject;
            if (frame.containerID != item.flags) {
                if (error) *error = CNTelemetryError(
                    AppDump27ProcessTelemetryErrorMalformedTrace,
                    @"Mismatched kcdata container identifier.");
                return nil;
            }
            [stack removeLastObject];
            if (frame.thread && frame.thread.sawSnapshot) {
                AppDump27ProcessInfo *task = CNCurrentTask(stack);
                if (task) task.threads = [task.threads arrayByAddingObject:frame.thread];
            }
            if (frame.task && frame.task.sawSnapshot) {
                [processes addObject:frame.task];
            }
        } else if (item.type == CNKCDataMachAbsoluteTime && item.size >= 8 && !snapshotTicks) {
            snapshotTicks = CNU64(payload, 0);
        } else if (item.type == CNKCDataStackshotTaskSnapshot) {
            AppDump27ProcessInfo *task = CNCurrentTask(stack);
            if (task) {
                CNParseTaskSnapshot(payload, item.size, item, task);
            }
        } else if (item.type == CNKCDataStackshotThreadSnapshot) {
            AppDump27ProcessThread *thread = CNTopThread(stack);
            if (thread) {
                CNParseThreadSnapshot(payload, item.size, item, thread);
            }
        } else if (item.type == CNKCDataStackshotThreadName) {
            AppDump27ProcessThread *thread = CNTopThread(stack);
            if (thread && item.size > 0) {
                NSUInteger max = item.size > 64 ? 64 : item.size;
                thread.name = CNNameFromBytes(payload, max, 0);
            }
        } else if (item.type >= CNKCDataArrayFirst &&
                   item.type <= CNKCDataArrayLast) {
            uint32_t elementType = (uint32_t)(item.flags >> 32);
            uint32_t count = (uint32_t)(item.flags & 0xffffffffULL);
            AppDump27ProcessInfo *task = CNCurrentTask(stack);
            if (elementType == CNKCDataLibraryLoadInfo64 && count > 0 &&
                task && !task.executableUUID) {
                uint32_t padding = item.type - CNKCDataArrayFirst;
                uint32_t dataSize = item.size >= padding
                    ? item.size - padding : item.size;
                if (dataSize >= 24) {
                    NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:payload + 8];
                    if (uuid) task.executableUUID = uuid;
                }
            }
        } else if (item.type == 0x901) { // STACKSHOT_KCTYPE_IOSTATS
            AppDump27ProcessInfo *task = CNCurrentTask(stack);
            uint32_t padding = (uint32_t)(item.flags & 0x0f);
            uint32_t actual = item.size >= padding
                ? item.size - padding : item.size;
            if (task && !task.io) task.io = CNParseIOStatistics(payload, actual);
        }

        offset = payloadOffset + item.size;
    }

    if (stack.count != 0 || !sawEnd) {
        if (error) *error = CNTelemetryError(
            AppDump27ProcessTelemetryErrorMalformedTrace,
            @"Trace ended before its container or buffer terminator.");
        return nil;
    }
    if (processes.count == 0) {
        if (error) *error = CNTelemetryError(
            AppDump27ProcessTelemetryErrorNoTrace,
            @"The stackshot contained no process snapshots.");
        return nil;
    }
    for (AppDump27ProcessInfo *process in processes) process.snapshotTicks = snapshotTicks;
    return processes;
}

static void CNApplyExecutablePaths(NSArray<AppDump27ProcessInfo *> *processes,
                                  NSDictionary<NSUUID *, NSString *> *paths)
{
    for (AppDump27ProcessInfo *process in processes) {
        if (!process.executableUUID) continue;
        NSString *path = paths[process.executableUUID];
        if (path.length) process.executablePath = path;
    }
}

static NSArray<AppDump27ProcessInfo *> *
CNSortProcesses(NSArray<AppDump27ProcessInfo *> *processes)
{
    return [processes sortedArrayUsingComparator:^NSComparisonResult(
        AppDump27ProcessInfo *a, AppDump27ProcessInfo *b) {
        if (a.pid != b.pid) return a.pid < b.pid ? NSOrderedAscending : NSOrderedDescending;
        if (a.uniquePID != b.uniquePID) {
            return a.uniquePID < b.uniquePID ? NSOrderedAscending : NSOrderedDescending;
        }
        return [a.displayName localizedCaseInsensitiveCompare:b.displayName];
    }];
}

#pragma mark - Private MetricMeasurement helpers

static void *CNLoadMetricMeasurement(void)
{
    return dlopen("/System/Library/PrivateFrameworks/MetricMeasurement.framework/MetricMeasurement",
                  RTLD_NOW);
}

typedef int64_t (*CNSandboxConsumeFn)(const char *);
typedef int (*CNSandboxReleaseFn)(int64_t);

static int64_t CNConsumeSandboxToken(id token)
{
    if (![token isKindOfClass:NSString.class] ||
        ![token length]) return -1;
    CNSandboxConsumeFn consume =
        (CNSandboxConsumeFn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!consume) return -1;
    return consume([(NSString *)token UTF8String]);
}

static void CNReleaseSandboxToken(int64_t handle)
{
    if (handle < 0) return;
    CNSandboxReleaseFn release =
        (CNSandboxReleaseFn)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    if (release) release(handle);
}

static NSString *CNMetricDisplayName(NSString *tag)
{
    if (!tag.length) return @"";
    NSString *trimmed = tag;
    if ([trimmed hasPrefix:@"utilization."]) {
        trimmed = [trimmed substringFromIndex:@"utilization.".length];
    }
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *component in [trimmed componentsSeparatedByString:@"."]) {
        NSString *name = component;
        if ([name isEqualToString:@"cpu"]) name = @"CPU";
        else if ([name isEqualToString:@"io"]) name = @"I/O";
        else if ([name isEqualToString:@"qos"]) name = @"QoS";
        else if (name.length) {
            name = [[name substringToIndex:1].uppercaseString
                stringByAppendingString:[name substringFromIndex:1]];
        }
        if (name.length) [parts addObject:name];
    }
    return parts.count ? [parts componentsJoinedByString:@" · "] : tag;
}

@interface AppDump27TraceCaptureOperation : NSObject
@property (nonatomic, copy) void (^completion)(
    AppDump27ProcessTrace * _Nullable, NSError * _Nullable);
@property (nonatomic, strong, nullable) id manager;
@property (nonatomic, strong) dispatch_queue_t workQueue;
@property (nonatomic) BOOL finished;
@property (nonatomic) int64_t sandboxHandle;
@end

static AppDump27TraceCaptureOperation *gCaptureOperation;
static NSObject *gCaptureLock;

@interface AppDump27ProcessTelemetry ()
@end

@implementation AppDump27TraceCaptureOperation

- (instancetype)init
{
    self = [super init];
    if (self) {
        _workQueue = dispatch_queue_create("com.cyanide.process-telemetry",
                                           DISPATCH_QUEUE_SERIAL);
        _sandboxHandle = -1;
    }
    return self;
}

- (void)finishWithTrace:(AppDump27ProcessTrace *)trace error:(NSError *)error
{
    void (^completion)(AppDump27ProcessTrace *, NSError *) = nil;
    @synchronized(self) {
        if (self.finished) return;
        self.finished = YES;
        completion = self.completion;
        self.completion = nil;
    }
    @synchronized(gCaptureLock) {
        if (gCaptureOperation == self) gCaptureOperation = nil;
    }
    CNReleaseSandboxToken(self.sandboxHandle);
    self.sandboxHandle = -1;
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(trace, error);
    });
}

- (NSDictionary *)traceConfiguration
{
    return @{
        @"traceTemplate": @"PTTraceConfigTraceTemplateProfile",
        @"traceName": @"MXMiOSProcessList",
        @"traceDurationSecs": @1,
        @"traceTimeoutS": @10,
        @"compressWhenFinished": @NO,
        @"includeOSLogs": @NO,
        @"includeOSSignposts": @NO,
        @"skipNotification": @YES,
        @"symbolicate": @NO,
    };
}

- (void)start
{
    if (!CNLoadMetricMeasurement()) {
        [self finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureUnavailable,
            @"MetricMeasurement is unavailable on this device.")];
        return;
    }
    Class managerClass = NSClassFromString(@"MXMProxyServiceManager");
    if (!managerClass) {
        [self finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureUnavailable,
            @"The performance-trace helper is unavailable.")];
        return;
    }

    id manager = ((id (*)(id, SEL))objc_msgSend)(
        (id)managerClass, sel_registerName("shared"));
    if (!manager) {
        [self finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureUnavailable,
            @"The performance-trace manager is unavailable.")];
        return;
    }
    self.manager = manager;

    __weak typeof(self) weakSelf = self;
    void (^startReply)(BOOL, id, id, id) = ^(BOOL ok, id a, id b, id c) {
        AppDump27TraceCaptureOperation *strongSelf = weakSelf;
        if (!strongSelf) return;
        if (!ok) {
            [strongSelf finishWithTrace:nil error:CNTelemetryError(
                AppDump27ProcessTelemetryErrorCaptureRejected,
                @"The performance-trace helper rejected the capture request.")];
            return;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)),
                       strongSelf.workQueue, ^{
            AppDump27TraceCaptureOperation *inner = weakSelf;
            if (!inner || inner.finished) return;
            void (^stopReply)(id, id, id, id, id, id, id) =
                ^(id valueURL, id valueToken, id c, id d, id e, id f, id g) {
                    AppDump27TraceCaptureOperation *op = weakSelf;
                    if (!op) return;
                    [op handleStopReplyURL:valueURL token:valueToken];
                };
            @try {
                ((void (*)(id, SEL, id))objc_msgSend)(
                    manager, sel_registerName("_stopPerformanceTrace:"), stopReply);
            } @catch (NSException *exception) {
                [inner finishWithTrace:nil error:CNTelemetryError(
                    AppDump27ProcessTelemetryErrorCaptureRejected,
                    exception.reason ?: @"The trace stop request failed.")];
            }
        });
    };

    @try {
        ((void (*)(id, SEL, id, id))objc_msgSend)(
            manager, sel_registerName("_startPerformanceTrace:response:"),
            [self traceConfiguration], startReply);
    } @catch (NSException *exception) {
        [self finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureRejected,
            exception.reason ?: @"The trace start request failed.")];
        return;
    }

    __weak typeof(self) weakTimeoutSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20.0 * NSEC_PER_SEC)),
                   self.workQueue, ^{
        AppDump27TraceCaptureOperation *op = weakTimeoutSelf;
        if (!op || op.finished) return;
        [op finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureTimedOut,
            @"The process capture timed out.")];
    });
}

- (void)handleStopReplyURL:(id)valueURL token:(id)valueToken
{
    NSURL *url = [valueURL isKindOfClass:NSURL.class] ? valueURL : nil;
    if (!url && [valueURL isKindOfClass:NSString.class]) {
        url = [NSURL fileURLWithPath:valueURL];
    }
    if (!url) {
        [self finishWithTrace:nil error:CNTelemetryError(
            AppDump27ProcessTelemetryErrorCaptureRejected,
            @"The trace helper returned no trace file.")];
        return;
    }

    int64_t handle = CNConsumeSandboxToken(valueToken);
    self.sandboxHandle = handle;

    dispatch_async(self.workQueue, ^{
        NSString *caches = [NSSearchPathForDirectoriesInDomains(
            NSCachesDirectory, NSUserDomainMask, YES) firstObject];
        NSString *directory = [caches stringByAppendingPathComponent:@"ProcessTelemetry"];
        NSError *fileError = nil;
        if (![[NSFileManager defaultManager] createDirectoryAtPath:directory
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:&fileError]) {
            [self finishWithTrace:nil error:fileError ?: CNTelemetryError(
                AppDump27ProcessTelemetryErrorCaptureRejected,
                @"Could not create the trace cache directory.")];
            return;
        }
        NSString *destination = [directory stringByAppendingPathComponent:@"latest.atrc"];
        [(NSFileManager *)NSFileManager.defaultManager removeItemAtPath:destination error:nil];
        if (![[NSFileManager defaultManager] copyItemAtURL:url
                                                     toURL:[NSURL fileURLWithPath:destination]
                                                     error:&fileError]) {
            [self finishWithTrace:nil error:fileError ?: CNTelemetryError(
                AppDump27ProcessTelemetryErrorCaptureRejected,
                @"Could not copy the trace into AppDump27's cache.")];
            return;
        }

        CNReleaseSandboxToken(self.sandboxHandle);
        self.sandboxHandle = -1;

        NSError *parseError = nil;
        NSArray<AppDump27ProcessInfo *> *processes =
            [AppDump27ProcessTelemetry parseTraceAtURL:[NSURL fileURLWithPath:destination]
                                               error:&parseError];
        if (!processes.count) {
            [self finishWithTrace:nil error:parseError ?: CNTelemetryError(
                AppDump27ProcessTelemetryErrorMalformedTrace,
                @"No processes could be parsed from the trace.")];
            return;
        }
        // Without a kernel timestamp, the end of the capture is close enough.
        const uint64_t now = mach_absolute_time();
        for (AppDump27ProcessInfo *process in processes)
            if (!process.snapshotTicks) process.snapshotTicks = now;
        AppDump27ProcessTrace *trace = [AppDump27ProcessTrace new];
        trace.capturedAt = [NSDate date];
        trace.processes = processes;
        trace.tracePath = destination;
        [self finishWithTrace:trace error:nil];
    });
}

@end

@implementation AppDump27ProcessTelemetry

+ (void)initialize
{
    if (self == AppDump27ProcessTelemetry.class) {
        gCaptureLock = [NSObject new];
    }
}

+ (void)captureSnapshotWithCompletion:
    (void (^)(AppDump27ProcessTrace * _Nullable, NSError * _Nullable))completion
{
    if (!completion) return;
    AppDump27TraceCaptureOperation *operation =
        [[AppDump27TraceCaptureOperation alloc] init];
    operation.completion = completion;
    @synchronized(gCaptureLock) {
        if (gCaptureOperation) {
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(nil, CNTelemetryError(
                    AppDump27ProcessTelemetryErrorCaptureRejected,
                    @"A process capture is already in progress."));
            });
            return;
        }
        gCaptureOperation = operation;
    }
    [operation start];
}

+ (void)sampleLiveMetricsForPID:(int32_t)pid
                    completion:
    (void (^)(NSArray<AppDump27ProcessMetricSection *> * _Nullable,
              NSError * _Nullable))completion
{
    if (!completion) return;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            if (!CNLoadMetricMeasurement()) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(nil, CNTelemetryError(
                        AppDump27ProcessTelemetryErrorMetricsUnavailable,
                        @"MetricMeasurement is unavailable on this device."));
                });
                return;
            }

            Class proxyMetricClass = NSClassFromString(@"MXMProxyMetric");
            Class proxyProbeClass = NSClassFromString(@"MXMProxyProbe");
            if (!proxyMetricClass || !proxyProbeClass) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(nil, CNTelemetryError(
                        AppDump27ProcessTelemetryErrorMetricsUnavailable,
                        @"The live metric sampler is unavailable."));
                });
                return;
            }

            NSArray<NSDictionary<NSString *, id> *> *classes = @[
                @{@"id": @"cpu", @"title": @"CPU", @"class": @"MXMCPUMetric"},
                @{@"id": @"memory", @"title": @"Memory", @"class": @"MXMMemoryMetric"},
                @{@"id": @"disk", @"title": @"Disk I/O", @"class": @"MXMDiskMetric"},
                @{@"id": @"network", @"title": @"Network", @"class": @"MXMNetworkMetric"},
            ];
            NSMutableArray<AppDump27ProcessMetricSection *> *sections =
                [NSMutableArray array];

            for (NSDictionary<NSString *, id> *descriptor in classes) {
                @try {
                    Class metricClass = NSClassFromString(descriptor[@"class"]);
                    if (!metricClass) continue;
                    id allocated = ((id (*)(id, SEL))objc_msgSend)(
                        (id)metricClass, sel_registerName("alloc"));
                    id metric = ((id (*)(id, SEL, int32_t))objc_msgSend)(
                        allocated, sel_registerName("initWithProcessIdentifier:"), pid);
                    if (!metric) continue;
                    id proxyMetric = ((id (*)(id, SEL, id))objc_msgSend)(
                        ((id (*)(id, SEL))objc_msgSend)((id)proxyMetricClass,
                                                        sel_registerName("alloc")),
                        sel_registerName("initWithMetric:"), metric);
                    id proxyProbe = ((id (*)(id, SEL, id))objc_msgSend)(
                        ((id (*)(id, SEL))objc_msgSend)((id)proxyProbeClass,
                                                        sel_registerName("alloc")),
                        sel_registerName("initWithProxyMetric:"), proxyMetric);
                    NSUInteger stopReason = 0;
                    id result = ((id (*)(id, SEL, double, NSUInteger *))objc_msgSend)(
                        proxyProbe, sel_registerName("sampleWithTimeout:stopReason:"),
                        0.75, &stopReason);
                    if (!result) continue;
                    id rawSamples = [result respondsToSelector:sel_registerName("samples")]
                        ? ((id (*)(id, SEL))objc_msgSend)(result, sel_registerName("samples"))
                        : nil;
                    if (![rawSamples isKindOfClass:NSArray.class]) continue;
                    NSMutableArray<AppDump27ProcessMetricSample *> *samples =
                        [NSMutableArray array];
                    for (id raw in rawSamples) {
                        @try {
                            id tagObject = [raw respondsToSelector:sel_registerName("tag")]
                                ? ((id (*)(id, SEL))objc_msgSend)(raw, sel_registerName("tag"))
                                : nil;
                            NSString *tag = [tagObject respondsToSelector:
                                sel_registerName("domainNameString")]
                                ? ((id (*)(id, SEL))objc_msgSend)(
                                    tagObject, sel_registerName("domainNameString"))
                                : [tagObject description];
                            NSNumber *number = [raw respondsToSelector:
                                sel_registerName("asNumberValue")]
                                ? ((id (*)(id, SEL))objc_msgSend)(
                                    raw, sel_registerName("asNumberValue"))
                                : nil;
                            if (![tag isKindOfClass:NSString.class] ||
                                ![number isKindOfClass:NSNumber.class]) continue;
                            id unitObject = [raw respondsToSelector:sel_registerName("unit")]
                                ? ((id (*)(id, SEL))objc_msgSend)(raw, sel_registerName("unit"))
                                : nil;
                            NSString *unit = [unitObject respondsToSelector:
                                sel_registerName("symbol")]
                                ? ((id (*)(id, SEL))objc_msgSend)(
                                    unitObject, sel_registerName("symbol"))
                                : @"";
                            AppDump27ProcessMetricSample *sample =
                                [AppDump27ProcessMetricSample new];
                            sample.tag = tag;
                            sample.displayName = CNMetricDisplayName(tag);
                            sample.value = number.doubleValue;
                            sample.unit = [unit isKindOfClass:NSString.class] ? unit : @"";
                            sample.cumulative = [tag hasPrefix:@"utilization.cpu."] ||
                                                [tag hasPrefix:@"utilization.io."];
                            [samples addObject:sample];
                        } @catch (__unused NSException *exception) {
                        }
                    }
                    if (!samples.count) continue;
                    AppDump27ProcessMetricSection *section =
                        [AppDump27ProcessMetricSection new];
                    section.identifier = descriptor[@"id"];
                    section.title = descriptor[@"title"];
                    section.samples = samples;
                    [sections addObject:section];
                } @catch (__unused NSException *exception) {
                }
            }

            if (!sections.count) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    completion(nil, CNTelemetryError(
                        AppDump27ProcessTelemetryErrorMetricsUnavailable,
                        @"No live metrics were returned for this process."));
                });
                return;
            }
            NSArray<AppDump27ProcessMetricSection *> *result = [sections copy];
            dispatch_async(dispatch_get_main_queue(), ^{
                completion(result, nil);
            });
        }
    });
}

+ (AppDump27SystemUsage)systemUsage
{
    return [[AppDump27SystemUsageSampler new] sample];
}

+ (NSArray<AppDump27ProcessInfo *> *)parseTraceAtURL:(NSURL *)url
                                              error:(NSError **)error
{
    NSData *data = [NSData dataWithContentsOfURL:url
                                         options:NSDataReadingMappedIfSafe
                                           error:error];
    if (!data || data.length < 32) {
        if (error && !*error) {
            *error = CNTelemetryError(AppDump27ProcessTelemetryErrorNoTrace,
                                      @"The trace file is empty or unreadable.");
        }
        return nil;
    }
    return [self parseTraceData:data error:error];
}

+ (NSArray<AppDump27ProcessInfo *> *)parseTraceData:(NSData *)data
                                             error:(NSError **)error
{
    if (data.length < 32) {
        if (error) *error = CNTelemetryError(AppDump27ProcessTelemetryErrorNoTrace,
                                             @"The trace is too small to contain a stackshot.");
        return nil;
    }
    NSArray<NSNumber *> *magicPositions = nil;
    if (!CNFindMagicOffsets(data, &magicPositions)) {
        if (error) *error = CNTelemetryError(AppDump27ProcessTelemetryErrorNoTrace,
                                             @"No stackshot was found in the trace.");
        return nil;
    }

    NSDictionary<NSUUID *, NSString *> *pathMap = CNExecutablePathMap(data);
    NSError *lastError = nil;
    for (NSNumber *number in magicPositions) {
        NSUInteger magic = number.unsignedIntegerValue;
        NSArray<NSNumber *> *starts = @[@(magic), @(magic + 16)];
        for (NSNumber *startNumber in starts) {
            NSUInteger start = startNumber.unsignedIntegerValue;
            if (start > data.length) continue;
            NSError *candidateError = nil;
            NSArray<AppDump27ProcessInfo *> *candidate =
                CNParseStackshot(data, start, &candidateError);
            if (candidate.count) {
                CNApplyExecutablePaths(candidate, pathMap);
                return CNSortProcesses(candidate);
            }
            if (candidateError) lastError = candidateError;
        }
    }
    if (error) {
        *error = lastError ?: CNTelemetryError(
            AppDump27ProcessTelemetryErrorNoTrace,
            @"The trace's stackshot could not be decoded.");
    }
    return nil;
}

@end
