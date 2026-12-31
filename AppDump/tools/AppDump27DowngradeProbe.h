//
//  AppDump27DowngradeProbe.h
//  AppDump
//
//  「应用降级」探测：在 iOS 27 上确认哪个进程里 StoreKitUI / AppStoreDaemon
//  的类可用，为后面的降级（SKUI 或 ASDPurchaseManager）选路线。
//

#ifndef AppDump27DowngradeProbe_h
#define AppDump27DowngradeProbe_h

#import <Foundation/Foundation.h>

/// 依次尝试 AppStore、SpringBoard，返回可读的探测报告（纯文本）。
/// 阻塞，需在后台线程调用。内核读写未就绪时返回说明文字。
NSString *AppDump27DowngradeProbe(void);

#endif /* AppDump27DowngradeProbe_h */
