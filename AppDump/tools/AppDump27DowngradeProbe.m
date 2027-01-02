//
//  AppDump27DowngradeProbe.m
//  AppDump
//
//  应用降级探测：用 Terminus 的 RemoteCall 会话挂到目标进程（AppStore /
//  SpringBoard），查 StoreKitUI（旧 AppDump 的路子）和 AppStoreDaemon
//  （AppRetro 的路子）的类在不在、dlopen 能不能加载。
//
//  只做只读的类查找和两次无副作用的类方法调用，不提交任何购买请求。
//

#import "AppDump27DowngradeProbe.h"

#import <dlfcn.h>
#import <string.h>
#import <objc/runtime.h>
#import "TaskRop/RemoteCall.h"
#import "krw_bridge.h"
#import "utils.h"

static NSString * const kADProbeStoreKitUIPath =
    @"/System/Library/PrivateFrameworks/StoreKitUI.framework/StoreKitUI";
static NSString * const kADProbeAppStoreDaemonPath =
    @"/System/Library/PrivateFrameworks/AppStoreDaemon.framework/AppStoreDaemon";

// 查一个类是否存在：0 = 不存在，非 0 = 类对象地址。
static uint64_t ADProbeClass(RemoteCall *rc, const char *name)
{
    return remote_getClass(rc, name);
}

// 在目标进程里 dlopen 一个框架，返回 handle（0 = 失败）。
static uint64_t ADProbeDlopen(RemoteCall *rc, NSString *path)
{
    uint64_t str = remote_alloc_str(rc, path.UTF8String);
    if (!str) return 0;
    uint64_t handle = RemoteArbCall(rc, dlopen, str, (uint64_t)RTLD_NOW);
    RemoteArbCall(rc, free, str);
    return handle;
}

// 对类对象发一个类方法（无参数）。类不存在时不调用。
static uint64_t ADProbeClassMsg(RemoteCall *rc, uint64_t cls, const char *selName)
{
    if (!cls) return 0;
    uint64_t sel = remote_sel(rc, selName);
    if (!sel) return 0;
    return remote_msg(rc, cls, sel, 0, 0, 0, 0);
}

static void ADProbeOneProcess(NSString *processName, NSMutableArray<NSString *> *out)
{
    [out addObject:[NSString stringWithFormat:@"=== %@ ===", processName]];

    RemoteCall *rc = [[RemoteCall alloc] initWithProcess:processName useMigFilterBypass:NO];
    if (!rc) {
        NSString *why = [RemoteCall lastInitError] ?: @"unknown";
        [out addObject:[NSString stringWithFormat:@"附着失败：%@", why]];
        return;
    }
    [out addObject:[NSString stringWithFormat:@"附着成功 pid=%d", rc.pid]];

    // 1) 先看进程里已经加载的类（不 dlopen）。
    NSArray<NSString *> *classes = @[
        @"SKUIItemOffer", @"SKUIItem", @"SKUIItemStateCenter", @"SKUIClientContext",
        @"ASDPurchase", @"ASDPurchaseManager", @"SSPurchase", @"ISStoreURLOperation",
    ];
    NSMutableDictionary<NSString *, NSNumber *> *before = [NSMutableDictionary dictionary];
    for (NSString *cls in classes) {
        uint64_t addr = ADProbeClass(rc, cls.UTF8String);
        before[cls] = @(addr);
        [out addObject:[NSString stringWithFormat:@"  %-22s %@", cls.UTF8String,
                        addr ? [NSString stringWithFormat:@"存在 0x%llx", (unsigned long long)addr] : @"—"]];
    }

    // 2) dlopen 两个框架（如果它们没被加载的话），再看一次类。
    uint64_t hStoreKitUI = ADProbeDlopen(rc, kADProbeStoreKitUIPath);
    uint64_t hAppStoreDaemon = ADProbeDlopen(rc, kADProbeAppStoreDaemonPath);
    [out addObject:[NSString stringWithFormat:@"  dlopen StoreKitUI       = %@",
                    hStoreKitUI ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)hStoreKitUI] : @"失败"]];
    [out addObject:[NSString stringWithFormat:@"  dlopen AppStoreDaemon   = %@",
                    hAppStoreDaemon ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)hAppStoreDaemon] : @"失败"]];

    // 3) dlopen 之后重新查一遍（有些类只有加载了框架才找得到）。
    for (NSString *cls in classes) {
        if (before[cls].unsignedLongLongValue) continue;
        uint64_t addr = ADProbeClass(rc, cls.UTF8String);
        if (addr) {
            [out addObject:[NSString stringWithFormat:@"  %-22s dlopen 后出现 0x%llx",
                            cls.UTF8String, (unsigned long long)addr]];
        }
    }

    // 4) 两个无副作用的类方法（类存在才调）。
    uint64_t ctxCls = ADProbeClass(rc, "SKUIClientContext");
    uint64_t ctx = ADProbeClassMsg(rc, ctxCls, "defaultContext");
    [out addObject:[NSString stringWithFormat:@"  [SKUIClientContext defaultContext] = %@",
                    ctx ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)ctx] : @"nil"]];

    uint64_t mgrCls = ADProbeClass(rc, "ASDPurchaseManager");
    uint64_t mgr = ADProbeClassMsg(rc, mgrCls, "sharedManager");
    [out addObject:[NSString stringWithFormat:@"  [ASDPurchaseManager sharedManager] = %@",
                    mgr ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)mgr] : @"nil"]];

    [rc destroyRemoteCall];
    [out addObject:@"会话已销毁"];
}

NSString *AppDump27DowngradeProbe(void)
{
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    [out addObject:@"应用降级 · 环境探测"];
    if (!ds_is_ready()) {
        [out addObject:@"内核读写未就绪：请先运行漏洞，再回来探测。"];
        return [out componentsJoinedByString:@"\n"];
    }
    [out addObject:@"内核读写已就绪"];

    // 诊断：进程表能不能读出来（RemoteCall 按名字附着依赖 procbyname / p_name 偏移）
    {
        int cnt = 0;
        proc_entry_t *list = proclist(NULL, &cnt);
        [out addObject:[NSString stringWithFormat:@"进程表：%d 个", cnt]];
        if (list && cnt > 0) {
            NSMutableArray<NSString *> *hit = [NSMutableArray array];
            for (int i = 0; i < cnt; i++) {
                const char *n = list[i].name;
                if (strcasestr(n, "spring") || strcasestr(n, "store") ||
                    strcasestr(n, "appdump")) {
                    [hit addObject:[NSString stringWithFormat:@"%d:%s", list[i].pid, n]];
                }
            }
            [out addObject:[NSString stringWithFormat:@"关键字命中：%@",
                            hit.count ? [hit componentsJoinedByString:@" "] : @"（无）"]];
            NSMutableArray<NSString *> *sample = [NSMutableArray array];
            for (int i = 0; i < cnt && i < 6; i++) {
                [sample addObject:[NSString stringWithFormat:@"%d:%s", list[i].pid, list[i].name]];
            }
            [out addObject:[NSString stringWithFormat:@"前 6 项：%@",
                            [sample componentsJoinedByString:@" "]]];
        }
        free_proclist(list);
        uint64_t sb = procbyname("SpringBoard");
        [out addObject:[NSString stringWithFormat:@"procbyname(SpringBoard) = %@",
                        sb ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)sb] : @"0"]];
    }

    for (NSString *name in @[ @"AppStore", @"SpringBoard" ]) {
        ADProbeOneProcess(name, out);
    }
    return [out componentsJoinedByString:@"\n"];
}
