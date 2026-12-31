//
//  AppDump-Bridging-Header.h
//  AppDump
//

@import UIKit;
#import <Foundation/Foundation.h>

// 27 漏洞利用后端（libkrw F2 / ANE plane-id）—— 由原 AppDump27-f2 的
// libkrw + krw_bridge + offsets_profile 移植而来，对外仍是 ds_* API。
#import "krw_bridge.h"
#import "libkrw.h"
#import "offsets_profile.h"
#import "offsets.h"
#import "utils.h"
#import "vnode.h"
#import "apfs.h"
#import "vfs.h"
#import "sbx.h"
#import "decrypt.h"
#import "AppDumpKernelLock.h"
#import "FairPlayCore.h"
#import "tools/AppDump27ProcessViewerController.h"
#import "tools/AppDump27DowngradeProbe.h"

#import <zlib.h>

long findcachedataoff(const char *mgkey);

@interface UIDevice(Private)
+ (BOOL)_hasHomeButton;
@end
