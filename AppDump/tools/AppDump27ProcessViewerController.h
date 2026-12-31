#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Userspace-first process viewer. The list and per-process telemetry do not
/// touch kernel R/W. Privileged actions remain behind an explicit transition
/// to the kernel-backed Process Viewer.
@interface AppDump27ProcessViewerController : UITableViewController
@end

NS_ASSUME_NONNULL_END
