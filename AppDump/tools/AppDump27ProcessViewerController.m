#import "AppDump27ProcessViewerController.h"

#import "AppDump27ProcessTelemetry.h"

#import <mach/mach_time.h>

#import <stdarg.h>
#import <stdio.h>

// AppDump27 移植：没有多语言表，直接用原文字符串。
#define AppDump27Localized(s) (s)

// 内核版 Process Viewer（Force Quit）不移植：恒不可用，相关菜单项/入口自动隐藏。
static inline BOOL settings_kernel_process_viewer_available(void) { return NO; }
static inline UIViewController *settings_make_kernel_process_viewer(void) { return nil; }

static inline void AppDump27ProcLog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

static NSString * const kProcessViewerAutoRefreshSecondsKey = @"procmgrAutoRefreshSeconds";

#pragma mark - Formatting

static NSString *CNBytesString(uint64_t bytes)
{
    return [NSByteCountFormatter stringFromByteCount:(long long)bytes
                                          countStyle:NSByteCountFormatterCountStyleMemory];
}

static double CNTicksToSeconds(uint64_t ticks)
{
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&timebase); });
    if (timebase.denom == 0) return 0;
    return (double)ticks * (double)timebase.numer /
           (double)timebase.denom / 1000000000.0;
}

static NSString *CNTicksString(uint64_t ticks)
{
    return [NSString stringWithFormat:@"%.3f s", CNTicksToSeconds(ticks)];
}

static NSString *CNDateFromUnixSeconds(uint64_t seconds)
{
    if (!seconds) return @"—";
    NSDate *date = [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)seconds];
    return [NSDateFormatter localizedStringFromDate:date
                                          dateStyle:NSDateFormatterMediumStyle
                                          timeStyle:NSDateFormatterMediumStyle];
}

static NSString *CNQoSName(uint32_t qos)
{
    switch (qos) {
        case 1: return @"Maintenance";
        case 2: return @"Background";
        case 3: return @"Utility";
        case 4: return @"Legacy";
        case 5: return @"User Initiated";
        case 6: return @"User Interactive";
        default: return @"Unspecified";
    }
}

static NSString *CNThreadStateName(uint32_t state)
{
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    if (state & 0x01) [parts addObject:AppDump27Localized(@"Waiting")];
    if (state & 0x02) [parts addObject:AppDump27Localized(@"Suspended")];
    if (state & 0x04) [parts addObject:AppDump27Localized(@"Running")];
    if (state & 0x08) [parts addObject:AppDump27Localized(@"Uninterruptible")];
    if (state & 0x30) [parts addObject:AppDump27Localized(@"Terminating")];
    if (state & 0x80) [parts addObject:AppDump27Localized(@"Idle")];
    return parts.count ? [parts componentsJoinedByString:@" · "] : AppDump27Localized(@"Unknown");
}

static NSString *CNCountAndBytes(uint64_t count, uint64_t bytes)
{
    return [NSString stringWithFormat:@"%llu ops · %@",
        (unsigned long long)count, CNBytesString(bytes)];
}

static NSString *CNMetricSampleString(AppDump27ProcessMetricSample *sample)
{
    NSString *unit = sample.unit ?: @"";
    if ([unit isEqualToString:@"byte"]) {
        return CNBytesString((uint64_t)MAX(sample.value, 0));
    }
    if ([unit isEqualToString:@"ns"]) {
        return [NSString stringWithFormat:@"%.3f s", sample.value / 1000000000.0];
    }
    NSNumberFormatter *formatter = [[NSNumberFormatter alloc] init];
    formatter.numberStyle = NSNumberFormatterDecimalStyle;
    formatter.maximumFractionDigits = 3;
    formatter.usesGroupingSeparator = YES;
    NSString *number = [formatter stringFromNumber:@(sample.value)];
    if (!number) number = [NSString stringWithFormat:@"%.3f", sample.value];
    return unit.length ? [NSString stringWithFormat:@"%@ %@", number, unit] : number;
}

#pragma mark - Table cells and detail model

@interface CNProcRowCell : UITableViewCell
@property (nonatomic, strong) UILabel *nameLabel;
@property (nonatomic, strong) UILabel *detailLabel;
@property (nonatomic, strong) UILabel *cpuLabel;
@property (nonatomic, strong) UILabel *memoryLabel;
- (void)configureWithProcess:(AppDump27ProcessInfo *)process cpu:(nullable NSNumber *)cpu;
@end

@implementation CNProcRowCell

- (instancetype)initWithStyle:(UITableViewCellStyle)style
               reuseIdentifier:(NSString *)reuseIdentifier
{
    self = [super initWithStyle:style reuseIdentifier:reuseIdentifier];
    if (!self) return nil;
    self.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    _nameLabel = [UILabel new];
    _nameLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _nameLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    _nameLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    _detailLabel = [UILabel new];
    _detailLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _detailLabel.font = [UIFont systemFontOfSize:12];
    _detailLabel.textColor = UIColor.secondaryLabelColor;
    _detailLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    _cpuLabel = [UILabel new];
    _cpuLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _cpuLabel.font = [UIFont monospacedDigitSystemFontOfSize:15 weight:UIFontWeightMedium];
    _cpuLabel.textAlignment = NSTextAlignmentRight;
    _memoryLabel = [UILabel new];
    _memoryLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _memoryLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    _memoryLabel.textColor = UIColor.secondaryLabelColor;
    _memoryLabel.textAlignment = NSTextAlignmentRight;
    [self.contentView addSubview:_nameLabel];
    [self.contentView addSubview:_detailLabel];
    [self.contentView addSubview:_cpuLabel];
    [self.contentView addSubview:_memoryLabel];

    [NSLayoutConstraint activateConstraints:@[
        [_nameLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16],
        [_nameLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:8],
        [_nameLabel.trailingAnchor constraintLessThanOrEqualToAnchor:_memoryLabel.leadingAnchor constant:-8],
        [_detailLabel.leadingAnchor constraintEqualToAnchor:_nameLabel.leadingAnchor],
        [_detailLabel.topAnchor constraintEqualToAnchor:_nameLabel.bottomAnchor constant:2],
        [_detailLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-8],
        [_detailLabel.trailingAnchor constraintLessThanOrEqualToAnchor:_memoryLabel.leadingAnchor constant:-8],
        [_memoryLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-32],
        [_memoryLabel.lastBaselineAnchor constraintEqualToAnchor:_detailLabel.lastBaselineAnchor],
        [_cpuLabel.trailingAnchor constraintEqualToAnchor:_memoryLabel.trailingAnchor],
        [_cpuLabel.widthAnchor constraintEqualToAnchor:_memoryLabel.widthAnchor],
        [_cpuLabel.lastBaselineAnchor constraintEqualToAnchor:_nameLabel.lastBaselineAnchor],
        [_memoryLabel.widthAnchor constraintEqualToConstant:82],
    ]];
    return self;
}

- (void)configureWithProcess:(AppDump27ProcessInfo *)process cpu:(NSNumber *)cpu
{
    self.nameLabel.text = process.displayName;
    self.detailLabel.text = [NSString stringWithFormat:@"PID %d · %lu threads",
        process.pid, (unsigned long)process.threadCount];
    self.memoryLabel.text = CNBytesString(process.footprintBytes);
    self.cpuLabel.text = cpu != nil ? [NSString stringWithFormat:@"%.1f%%", cpu.doubleValue] : @"—";
    // Busy processes stand out from the many idle ones.
    self.cpuLabel.textColor = cpu.doubleValue >= 0.05 ? UIColor.labelColor : UIColor.tertiaryLabelColor;
    self.cpuLabel.accessibilityLabel = cpu != nil ? [@"CPU " stringByAppendingString:self.cpuLabel.text] : nil;
}
@end

@interface CNProcDetailRow : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *value;
@end
@implementation CNProcDetailRow
@end

@interface CNProcDetailSection : NSObject
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSArray<CNProcDetailRow *> *rows;
@property (nonatomic, copy, nullable) NSString *footer;
@end
@implementation CNProcDetailSection
@end

static CNProcDetailRow *CNRow(NSString *title, NSString *value)
{
    CNProcDetailRow *row = [CNProcDetailRow new];
    row.title = title;
    row.value = value ?: @"—";
    return row;
}

@interface CNProcDetailCell : UITableViewCell
@property (nonatomic, strong) UILabel *fieldLabel;
@property (nonatomic, strong) UILabel *valueLabel;
@end

@implementation CNProcDetailCell

- (instancetype)initWithStyle:(UITableViewCellStyle)style
               reuseIdentifier:(NSString *)reuseIdentifier
{
    self = [super initWithStyle:style reuseIdentifier:reuseIdentifier];
    if (!self) return nil;
    self.selectionStyle = UITableViewCellSelectionStyleNone;
    _fieldLabel = [UILabel new];
    _fieldLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _fieldLabel.font = [UIFont systemFontOfSize:11 weight:UIFontWeightSemibold];
    _fieldLabel.textColor = UIColor.secondaryLabelColor;
    _fieldLabel.numberOfLines = 0;
    _valueLabel = [UILabel new];
    _valueLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _valueLabel.font = [UIFont systemFontOfSize:14];
    _valueLabel.numberOfLines = 0;
    [self.contentView addSubview:_fieldLabel];
    [self.contentView addSubview:_valueLabel];
    [NSLayoutConstraint activateConstraints:@[
        [_fieldLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16],
        [_fieldLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16],
        [_fieldLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:8],
        [_valueLabel.leadingAnchor constraintEqualToAnchor:_fieldLabel.leadingAnchor],
        [_valueLabel.trailingAnchor constraintEqualToAnchor:_fieldLabel.trailingAnchor],
        [_valueLabel.topAnchor constraintEqualToAnchor:_fieldLabel.bottomAnchor constant:2],
        [_valueLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-8],
    ]];
    return self;
}
@end

@class AppDump27ProcessDetailController;

@interface AppDump27ProcessDetailController : UITableViewController
@property (nonatomic, strong) AppDump27ProcessInfo *process;
@property (nonatomic, copy) NSArray<CNProcDetailSection *> *staticSections;
@property (nonatomic, copy) NSArray<CNProcDetailSection *> *sections;
@property (nonatomic, copy) NSArray<AppDump27ProcessMetricSection *> *metricSections;
@property (nonatomic) BOOL loadingMetrics;
@property (nonatomic, copy, nullable) NSString *metricError;
@property (nonatomic, strong) UIBarButtonItem *refreshItem;
@property (nonatomic, strong) UIBarButtonItem *spinnerItem;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
- (instancetype)initWithProcess:(AppDump27ProcessInfo *)process;
@end

#pragma mark - Userspace Process Viewer

typedef NS_ENUM(NSInteger, CNProcSort) {
    CNProcSortCPU = 0,
    CNProcSortPID,
    CNProcSortName,
    CNProcSortMemory,
    CNProcSortThreads,
};

@interface AppDump27ProcessViewerController () <UISearchResultsUpdating>
@property (nonatomic, strong, nullable) AppDump27ProcessTrace *trace;
@property (nonatomic, copy) NSArray<AppDump27ProcessInfo *> *allProcesses;
@property (nonatomic, copy) NSArray<AppDump27ProcessInfo *> *visibleProcesses;
// By uniquePID, between the last two snapshots; empty after the first one.
@property (nonatomic, copy) NSDictionary<NSNumber *, NSNumber *> *cpuPercent;
@property (nonatomic, strong) UISearchController *searchController;
@property (nonatomic, copy) NSString *filter;
@property (nonatomic) CNProcSort sort;
@property (nonatomic, strong) AppDump27SystemUsageSampler *usageSampler;
@property (nonatomic, strong) NSTimer *usageTimer;
@property (nonatomic) AppDump27SystemUsage usage;
@property (nonatomic) BOOL capturing;
@property (nonatomic, strong) UIView *summaryHeader;
@property (nonatomic, strong) UILabel *headerTitleLabel;
@property (nonatomic, strong) UILabel *headerDetailLabel;
@property (nonatomic, strong) UIView *emptyView;
@property (nonatomic, strong) UILabel *emptyLabel;
@property (nonatomic, strong) UIButton *emptyButton;
@property (nonatomic, strong) UIBarButtonItem *refreshItem;
@property (nonatomic, strong) UIBarButtonItem *timerItem;
@property (nonatomic, strong, nullable) NSTimer *autoRefreshTimer;
@property (nonatomic) BOOL viewerVisible;
@end

@implementation AppDump27ProcessViewerController

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"Process Viewer";
    self.allProcesses = @[];
    self.visibleProcesses = @[];
    self.filter = @"";
    self.sort = CNProcSortCPU;
    self.cpuPercent = @{};
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 56;
    self.tableView.separatorStyle = UITableViewCellSeparatorStyleSingleLine;
    self.usageSampler = [AppDump27SystemUsageSampler new];

    self.searchController = [[UISearchController alloc] initWithSearchResultsController:nil];
    self.searchController.searchResultsUpdater = self;
    self.searchController.obscuresBackgroundDuringPresentation = NO;
    self.searchController.searchBar.placeholder = @"Filter by name, PID, or path";
    self.navigationItem.searchController = self.searchController;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.definesPresentationContext = YES;

    self.refreshControl = [UIRefreshControl new];
    [self.refreshControl addTarget:self
                            action:@selector(captureSnapshot)
                  forControlEvents:UIControlEventValueChanged];

    [self buildSummaryHeader];
    [self buildEmptyState];
    [self configureNavigationItems];
    NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
    [nc addObserver:self
           selector:@selector(viewerDidEnterBackground:)
               name:UIApplicationDidEnterBackgroundNotification
             object:nil];
    [nc addObserver:self
           selector:@selector(viewerDidBecomeActive:)
               name:UIApplicationDidBecomeActiveNotification
             object:nil];
    [self updateHeader];
    [self updateEmptyState];
    [self captureSnapshot];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    self.viewerVisible = YES;
    [self startUsageTimer];
    [self startAutoRefreshTimerIfNeeded];
}

- (void)viewWillDisappear:(BOOL)animated
{
    [super viewWillDisappear:animated];
    self.viewerVisible = NO;
    [self stopAutoRefreshTimer];
    [self stopUsageTimer];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self.autoRefreshTimer invalidate];
    [self.usageTimer invalidate];
}

- (void)buildSummaryHeader
{
    self.summaryHeader = [[UIView alloc] initWithFrame:CGRectMake(0, 0,
        MAX(self.tableView.bounds.size.width, 1.0), 86)];
    self.summaryHeader.backgroundColor = UIColor.clearColor;
    self.headerTitleLabel = [[UILabel alloc] init];
    self.headerTitleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    self.headerTitleLabel.textColor = UIColor.labelColor;
    self.headerDetailLabel = [[UILabel alloc] init];
    self.headerDetailLabel.font = [UIFont systemFontOfSize:12];
    self.headerDetailLabel.textColor = UIColor.secondaryLabelColor;
    self.headerDetailLabel.numberOfLines = 2;
    [self.summaryHeader addSubview:self.headerTitleLabel];
    [self.summaryHeader addSubview:self.headerDetailLabel];
    self.tableView.tableHeaderView = self.summaryHeader;
    [self layoutSummaryHeader];
}

- (void)layoutSummaryHeader
{
    if (!self.summaryHeader) return;
    CGFloat width = MAX(self.tableView.bounds.size.width, 1.0);
    if (fabs(self.summaryHeader.bounds.size.width - width) > 0.5) {
        CGRect frame = self.summaryHeader.frame;
        frame.size.width = width;
        self.summaryHeader.frame = frame;
        self.tableView.tableHeaderView = self.summaryHeader;
    }
    UIEdgeInsets safe = self.view.safeAreaInsets;
    CGFloat left = safe.left + 16, textWidth = width - safe.left - safe.right - 32;
    self.headerTitleLabel.frame = CGRectMake(left, 10, textWidth, 20);
    self.headerDetailLabel.frame = CGRectMake(left, 32, textWidth, 44);
}

- (void)buildEmptyState
{
    self.emptyView = [[UIView alloc] initWithFrame:self.tableView.bounds];
    self.emptyLabel = [UILabel new];
    self.emptyLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.emptyLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    self.emptyLabel.textColor = UIColor.secondaryLabelColor;
    self.emptyLabel.textAlignment = NSTextAlignmentCenter;
    self.emptyLabel.numberOfLines = 0;
    self.emptyButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.emptyButton.translatesAutoresizingMaskIntoConstraints = NO;
    UIButtonConfiguration *configuration = [UIButtonConfiguration filledButtonConfiguration];
    configuration.title = AppDump27Localized(@"Capture Snapshot");
    self.emptyButton.configuration = configuration;
    [self.emptyButton addTarget:self
                         action:@selector(captureSnapshot)
               forControlEvents:UIControlEventTouchUpInside];
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        self.emptyLabel, self.emptyButton
    ]];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    stack.axis = UILayoutConstraintAxisVertical;
    stack.alignment = UIStackViewAlignmentCenter;
    stack.spacing = 12;
    [self.emptyView addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.centerXAnchor constraintEqualToAnchor:self.emptyView.centerXAnchor],
        [stack.centerYAnchor constraintEqualToAnchor:self.emptyView.centerYAnchor],
        [stack.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.emptyView.leadingAnchor constant:24],
        [stack.trailingAnchor constraintLessThanOrEqualToAnchor:self.emptyView.trailingAnchor constant:-24],
    ]];
}

- (void)configureNavigationItems
{
    self.refreshItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh
                             target:self
                             action:@selector(captureSnapshot)];
    [self updateRefreshItem];
    self.timerItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"timer"]
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(showAutoRefreshOptions:)];
    self.timerItem.accessibilityLabel = AppDump27Localized(@"Auto Refresh");

    NSArray<NSString *> *sortTitles = @[@"CPU", @"PID", @"Name", @"Memory", @"Threads"];
    NSMutableArray<UIMenuElement *> *sortElements = [NSMutableArray array];
    for (NSUInteger i = 0; i < sortTitles.count; ++i) {
        __weak typeof(self) weakSelf = self;
        UIAction *action = [UIAction actionWithTitle:sortTitles[i]
                                                image:nil
                                           identifier:nil
                                              handler:^(__unused UIAction *selected) {
            AppDump27ProcessViewerController *strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.sort = (CNProcSort)i;
            [strongSelf applyFilterAndSort];
            [strongSelf configureNavigationItems];
        }];
        action.state = (self.sort == (CNProcSort)i) ? UIMenuElementStateOn : UIMenuElementStateOff;
        [sortElements addObject:action];
    }
    UIMenu *sortMenu = [UIMenu menuWithTitle:@"Sort By"
                                        image:[UIImage systemImageNamed:@"arrow.up.arrow.down"]
                                   identifier:nil
                                      options:0
                                     children:sortElements];

    UIMenu *menu = sortMenu;
    if (settings_kernel_process_viewer_available()) {
        __weak typeof(self) weakSelf = self;
        UIAction *kernelAction = [UIAction actionWithTitle:@"Kernel Viewer (Force Quit)…"
                                                       image:[UIImage systemImageNamed:@"lock.open"]
                                                  identifier:nil
                                                     handler:^(__unused UIAction *selected) {
            [weakSelf presentKernelViewerWarning];
        }];
        menu = [UIMenu menuWithTitle:@""
                                image:nil
                           identifier:nil
                              options:0
                             children:@[sortMenu, kernelAction]];
    }
    UIBarButtonItem *menuItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"ellipsis.circle"]
                 menu:menu];
    self.navigationItem.rightBarButtonItems = @[self.refreshItem, self.timerItem, menuItem];
}

- (void)startUsageTimer
{
    [self stopUsageTimer];
    [self updateUsage];
    __weak typeof(self) weakSelf = self;
    NSTimer *timer = [NSTimer timerWithTimeInterval:1.0 repeats:YES block:^(__unused NSTimer *timer) {
        [weakSelf updateUsage];
    }];
    self.usageTimer = timer;
    [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
}

- (void)stopUsageTimer
{
    [self.usageTimer invalidate];
    self.usageTimer = nil;
}

- (void)updateUsage
{
    if (!self.usageSampler) return;
    self.usage = [self.usageSampler sample];
    [self updateHeader];
}

#pragma mark - Auto Refresh

// Same persisted setting as AppDump27 1.x, so an existing choice carries over.
- (NSTimeInterval)autoRefreshInterval
{
    double interval = [NSUserDefaults.standardUserDefaults
        doubleForKey:kProcessViewerAutoRefreshSecondsKey];
    return (interval > 0.0) ? interval : 0.0;
}

// A repeating legacy cadence is kept, but captureSnapshot refuses to start a
// second trace while one is still running. That prevents the expensive
// userspace capture from building up overlapping requests.
- (void)startAutoRefreshTimerIfNeeded
{
    [self stopAutoRefreshTimer];
    if (!self.viewerVisible) return;
    if (UIApplication.sharedApplication.applicationState != UIApplicationStateActive) return;
    NSTimeInterval interval = [self autoRefreshInterval];
    if (interval <= 0.0) return;
    __weak typeof(self) weakSelf = self;
    NSTimer *timer = [NSTimer timerWithTimeInterval:interval repeats:YES block:^(NSTimer *fired) {
        AppDump27ProcessViewerController *strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.viewerVisible ||
            UIApplication.sharedApplication.applicationState != UIApplicationStateActive) {
            [fired invalidate];
            return;
        }
        [strongSelf captureSnapshot];
    }];
    self.autoRefreshTimer = timer;
    [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
}

// Off while auto refresh is on (it would only flicker with every capture);
// otherwise off only while a capture is running.
- (void)updateRefreshItem
{
    self.refreshItem.enabled = !self.capturing && [self autoRefreshInterval] <= 0.0;
}

- (void)stopAutoRefreshTimer
{
    [self.autoRefreshTimer invalidate];
    self.autoRefreshTimer = nil;
}

- (void)viewerDidEnterBackground:(NSNotification *)note
{
    [self stopAutoRefreshTimer];
}

- (void)viewerDidBecomeActive:(NSNotification *)note
{
    [self startAutoRefreshTimerIfNeeded];
}

- (void)showAutoRefreshOptions:(UIBarButtonItem *)sender
{
    NSArray<NSNumber *> *options = @[ @0, @1, @2, @5, @10 ];
    NSTimeInterval current = [self autoRefreshInterval];
    UIAlertController *ac = [UIAlertController
        alertControllerWithTitle:@"Auto Refresh"
                         message:@"How often should the process list refresh itself?\n\nUserspace snapshots take a few seconds; a new capture only starts after the previous one finishes."
                  preferredStyle:UIAlertControllerStyleActionSheet];

    for (NSNumber *option in options) {
        NSTimeInterval seconds = option.doubleValue;
        NSString *title = (seconds <= 0.0)
            ? @"Off"
            : [NSString stringWithFormat:@"Every %d second%@", (int)seconds,
                                        ((int)seconds == 1) ? @"" : @"s"];
        if (seconds == current) title = [title stringByAppendingString:@" ✓"];
        __weak typeof(self) weakSelf = self;
        [ac addAction:[UIAlertAction actionWithTitle:title
                                              style:UIAlertActionStyleDefault
                                            handler:^(__unused UIAlertAction *action) {
            AppDump27ProcessViewerController *strongSelf = weakSelf;
            if (!strongSelf) return;
            [NSUserDefaults.standardUserDefaults
                setDouble:seconds forKey:kProcessViewerAutoRefreshSecondsKey];
            [strongSelf updateRefreshItem];
            [strongSelf startAutoRefreshTimerIfNeeded];
        }]];
    }
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                          style:UIAlertActionStyleCancel
                                        handler:nil]];
    ac.popoverPresentationController.barButtonItem = sender;
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)updateHeader
{
    if (!self.headerTitleLabel) return;
    if (self.trace) {
        NSUInteger threads = 0;
        for (AppDump27ProcessInfo *process in self.allProcesses) {
            threads += process.threadCount;
        }
        self.headerTitleLabel.text = [NSString stringWithFormat:@"%lu processes · %lu threads",
            (unsigned long)self.allProcesses.count, (unsigned long)threads];
        NSString *captured = [NSDateFormatter localizedStringFromDate:self.trace.capturedAt
                                                            dateStyle:NSDateFormatterNoStyle
                                                            timeStyle:NSDateFormatterMediumStyle];
        NSString *ram = self.usage.usedMemoryBytes ? CNBytesString(self.usage.usedMemoryBytes) : @"—";
        NSString *cpu = self.usage.haveCPU
            ? [NSString stringWithFormat:@"%.1f%%", self.usage.cpuFraction * 100.0] : @"—";
        self.headerDetailLabel.text = [NSString stringWithFormat:
            @"Userspace snapshot · %@\nRAM %@ · CPU %@", captured, ram, cpu];
    } else if (self.capturing) {
        self.headerTitleLabel.text = @"Capturing process trace…";
        self.headerDetailLabel.text = @"Userspace telemetry · no kernel R/W";
    } else {
        self.headerTitleLabel.text = @"No snapshot yet";
        self.headerDetailLabel.text = @"Userspace telemetry · no kernel R/W";
    }
}

- (void)updateEmptyState
{
    if (!self.emptyView) return;
    if (self.visibleProcesses.count > 0) {
        self.tableView.backgroundView = nil;
        return;
    }
    if (self.allProcesses.count > 0) {
        self.emptyLabel.text = @"No Matching Processes\nTry another name, PID, or path.";
        self.emptyButton.hidden = YES;
    } else if (self.capturing) {
        self.emptyLabel.text = @"Capturing process trace…";
        self.emptyButton.hidden = YES;
    } else {
        self.emptyLabel.text = @"No process snapshot yet";
        self.emptyButton.hidden = NO;
    }
    self.tableView.backgroundView = self.emptyView;
}

- (void)captureSnapshot
{
    if (self.capturing) return;
    self.capturing = YES;
    [self updateRefreshItem];
    [self updateHeader];
    [self updateEmptyState];
    __weak typeof(self) weakSelf = self;
    [AppDump27ProcessTelemetry captureSnapshotWithCompletion:^(
        AppDump27ProcessTrace *trace, NSError *error) {
        AppDump27ProcessViewerController *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.capturing = NO;
        [strongSelf updateRefreshItem];
        [strongSelf.refreshControl endRefreshing];
        if (trace) {
            const BOOL first = strongSelf.trace == nil;
            strongSelf.cpuPercent = AppDump27ProcessCPUPercent(strongSelf.allProcesses, trace.processes);
            strongSelf.trace = trace;
            strongSelf.allProcesses = trace.processes;
            AppDump27ProcLog("[PROCVIEW] userspace snapshot: %lu processes\n",
                     (unsigned long)trace.processes.count);
            [strongSelf applyFilterAndSort];
            // CPU use needs two snapshots, so take the second one right away.
            if (first && strongSelf.viewerVisible) [strongSelf captureSnapshot];
        } else {
            AppDump27ProcLog("[PROCVIEW] userspace capture failed: %s\n",
                     error.localizedDescription.UTF8String ?: "unknown");
            if (strongSelf.view.window) {
                UIAlertController *alert = [UIAlertController
                    alertControllerWithTitle:@"Capture Failed"
                                     message:error.localizedDescription
                              preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"OK"
                                                         style:UIAlertActionStyleDefault
                                                       handler:nil]];
                [strongSelf presentViewController:alert animated:YES completion:nil];
            }
            [strongSelf updateHeader];
            [strongSelf updateEmptyState];
        }
    }];
}

- (void)applyFilterAndSort
{
    NSString *query = [self.filter stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
    NSMutableArray<AppDump27ProcessInfo *> *filtered = [NSMutableArray array];
    for (AppDump27ProcessInfo *process in self.allProcesses) {
        if (!query.length ||
            [process.displayName.lowercaseString containsString:query] ||
            [process.executablePath.lowercaseString containsString:query] ||
            [[NSString stringWithFormat:@"%d", process.pid] containsString:query]) {
            [filtered addObject:process];
        }
    }
    [filtered sortUsingComparator:^NSComparisonResult(AppDump27ProcessInfo *a, AppDump27ProcessInfo *b) {
        switch (self.sort) {
            case CNProcSortCPU: {
                const double cpuA = self.cpuPercent[@(a.uniquePID)].doubleValue;
                const double cpuB = self.cpuPercent[@(b.uniquePID)].doubleValue;
                if (cpuA != cpuB) return cpuA > cpuB ? NSOrderedAscending : NSOrderedDescending;
                break;
            }
            case CNProcSortPID:
                if (a.pid != b.pid) return a.pid < b.pid ? NSOrderedAscending : NSOrderedDescending;
                break;
            case CNProcSortName: {
                NSComparisonResult result = [a.displayName localizedCaseInsensitiveCompare:b.displayName];
                if (result != NSOrderedSame) return result;
                break;
            }
            case CNProcSortMemory:
                if (a.footprintBytes != b.footprintBytes) {
                    return a.footprintBytes > b.footprintBytes
                        ? NSOrderedAscending : NSOrderedDescending;
                }
                break;
            case CNProcSortThreads:
                if (a.threadCount != b.threadCount) {
                    return a.threadCount > b.threadCount
                        ? NSOrderedAscending : NSOrderedDescending;
                }
                break;
        }
        return a.pid < b.pid ? NSOrderedAscending :
            (a.pid > b.pid ? NSOrderedDescending : NSOrderedSame);
    }];
    self.visibleProcesses = filtered;
    [self.tableView reloadData];
    [self updateHeader];
    [self updateEmptyState];
}

- (void)updateSearchResultsForSearchController:(UISearchController *)searchController
{
    self.filter = searchController.searchBar.text ?: @"";
    [self applyFilterAndSort];
}

- (void)presentKernelViewerWarning
{
    if (!settings_kernel_process_viewer_available()) return;
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:@"Kernel Viewer"
                         message:@"Force Quit requires kernel R/W. The normal Process Viewer is userspace-only and does not start the exploit."
                  preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                             style:UIAlertActionStyleCancel
                                           handler:nil]];
    __weak typeof(self) weakSelf = self;
    [alert addAction:[UIAlertAction actionWithTitle:@"Open Kernel Viewer"
                                             style:UIAlertActionStyleDefault
                                           handler:^(__unused UIAlertAction *action) {
        AppDump27ProcessViewerController *strongSelf = weakSelf;
        if (!strongSelf) return;
        UIViewController *viewer = settings_make_kernel_process_viewer();
        if (viewer) [strongSelf.navigationController pushViewController:viewer animated:YES];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    [self layoutSummaryHeader];
}

#pragma mark Table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
    return 1;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    return (NSInteger)self.visibleProcesses.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
    CNProcRowCell *cell = [tableView dequeueReusableCellWithIdentifier:@"process"];
    if (!cell) cell = [[CNProcRowCell alloc] initWithStyle:UITableViewCellStyleDefault
                                          reuseIdentifier:@"process"];
    AppDump27ProcessInfo *process = self.visibleProcesses[(NSUInteger)indexPath.row];
    [cell configureWithProcess:process cpu:self.cpuPercent[@(process.uniquePID)]];
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath
{
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    AppDump27ProcessInfo *process = self.visibleProcesses[(NSUInteger)indexPath.row];
    AppDump27ProcessDetailController *detail =
        [[AppDump27ProcessDetailController alloc] initWithProcess:process];
    [self.navigationController pushViewController:detail animated:YES];
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
    if (settings_kernel_process_viewer_available()) {
        return AppDump27Localized(@"Read-only view that doesn't need kernel access. CPU is the use between the last two snapshots; 100% is one full core. The total at the top covers all cores. Force Quit requires the Kernel Viewer.\n\nCredits: abooodix0 for the SysMetricMeasurement research.");
    }
    return AppDump27Localized(@"Read-only view that doesn't need kernel access. CPU is the use between the last two snapshots; 100% is one full core. The total at the top covers all cores.\n\nCredits: abooodix0 for the SysMetricMeasurement research.");
}

@end

#pragma mark - Process detail

@implementation AppDump27ProcessDetailController

- (instancetype)initWithProcess:(AppDump27ProcessInfo *)process
{
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) _process = process;
    return self;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = self.process.displayName;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 56;

    self.refreshItem = [[UIBarButtonItem alloc]
        initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh
                             target:self
                             action:@selector(loadLiveMetrics)];
    self.spinner = [[UIActivityIndicatorView alloc]
        initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    self.spinnerItem = [[UIBarButtonItem alloc] initWithCustomView:self.spinner];
    self.navigationItem.rightBarButtonItem = self.refreshItem;

    self.staticSections = [self buildStaticSections];
    self.metricSections = @[];
    [self rebuildSections];
    [self loadLiveMetrics];
}

- (void)setMetricsLoading:(BOOL)loading
{
    self.loadingMetrics = loading;
    if (loading) {
        [self.spinner startAnimating];
        self.navigationItem.rightBarButtonItem = self.spinnerItem;
    } else {
        [self.spinner stopAnimating];
        self.navigationItem.rightBarButtonItem = self.refreshItem;
    }
}

- (void)loadLiveMetrics
{
    if (self.loadingMetrics) return;
    [self setMetricsLoading:YES];
    self.metricSections = @[];
    self.metricError = nil;
    [self rebuildSections];
    int32_t pid = self.process.pid;
    __weak typeof(self) weakSelf = self;
    [AppDump27ProcessTelemetry sampleLiveMetricsForPID:pid completion:^(
        NSArray<AppDump27ProcessMetricSection *> *sections, NSError *error) {
        AppDump27ProcessDetailController *strongSelf = weakSelf;
        if (!strongSelf) return;
        [strongSelf setMetricsLoading:NO];
        if (sections.count) {
            strongSelf.metricSections = sections;
            strongSelf.metricError = nil;
        } else {
            strongSelf.metricSections = @[];
            strongSelf.metricError = error.localizedDescription ?:
                @"No live metrics were returned.";
        }
        [strongSelf rebuildSections];
    }];
}

- (void)rebuildSections
{
    NSMutableArray<CNProcDetailSection *> *all = [self.staticSections mutableCopy];
    if (self.loadingMetrics) {
        CNProcDetailSection *section = [CNProcDetailSection new];
        section.title = @"Live Metrics";
        section.rows = @[CNRow(@"Status", @"Sampling process metrics…")];
        [all addObject:section];
    } else if (self.metricError.length) {
        CNProcDetailSection *section = [CNProcDetailSection new];
        section.title = @"Live Metrics";
        section.rows = @[CNRow(@"Unavailable", self.metricError)];
        section.footer = @"Use the refresh button to retry.";
        [all addObject:section];
    } else {
        for (AppDump27ProcessMetricSection *metric in self.metricSections) {
            CNProcDetailSection *section = [CNProcDetailSection new];
            section.title = metric.title;
            NSMutableArray<CNProcDetailRow *> *rows = [NSMutableArray array];
            BOOL anyCumulative = NO;
            for (AppDump27ProcessMetricSample *sample in metric.samples) {
                [rows addObject:CNRow(sample.displayName, CNMetricSampleString(sample))];
                anyCumulative = anyCumulative || sample.cumulative;
            }
            section.rows = rows;
            section.footer = anyCumulative
                ? @"Counters are cumulative for this process." : nil;
            [all addObject:section];
        }
    }
    self.sections = all;
    [self.tableView reloadData];
}

- (NSArray<CNProcDetailSection *> *)buildStaticSections
{
    AppDump27ProcessInfo *p = self.process;
    NSMutableArray<CNProcDetailSection *> *sections = [NSMutableArray array];

    CNProcDetailSection *process = [CNProcDetailSection new];
    process.title = @"Process";
    NSMutableArray<CNProcDetailRow *> *rows = [NSMutableArray array];
    [rows addObject:CNRow(@"Name", p.displayName)];
    [rows addObject:CNRow(@"PID", [NSString stringWithFormat:@"%d", p.pid])];
    [rows addObject:CNRow(@"Unique PID", [NSString stringWithFormat:@"%llu",
        (unsigned long long)p.uniquePID])];
    if (p.parentPID >= 0) {
        [rows addObject:CNRow(@"Parent PID", [NSString stringWithFormat:@"%d", p.parentPID])];
    }
    [rows addObject:CNRow(@"UID", [NSString stringWithFormat:@"%u", p.uid])];
    [rows addObject:CNRow(@"GID", [NSString stringWithFormat:@"%u", p.gid])];
    if (p.executablePath.length) [rows addObject:CNRow(@"Executable", p.executablePath)];
    if (p.executableUUID) [rows addObject:CNRow(@"Executable UUID", p.executableUUID.UUIDString)];
    if (p.startTimeSeconds) {
        [rows addObject:CNRow(@"Started", CNDateFromUnixSeconds(p.startTimeSeconds))];
    }
    process.rows = rows;
    [sections addObject:process];

    CNProcDetailSection *memory = [CNProcDetailSection new];
    memory.title = @"Memory & Scheduling";
    rows = [NSMutableArray array];
    [rows addObject:CNRow(@"Physical footprint", CNBytesString(p.footprintBytes))];
    [rows addObject:CNRow(@"Peak resident size", CNBytesString(p.maximumResidentBytes))];
    [rows addObject:CNRow(@"Live threads", [NSString stringWithFormat:@"%lu",
        (unsigned long)p.threadCount])];
    [rows addObject:CNRow(@"Suspend count", [NSString stringWithFormat:@"%u", p.suspendCount])];
    [rows addObject:CNRow(@"Faults", [NSString stringWithFormat:@"%u", p.faults])];
    [rows addObject:CNRow(@"Page-ins", [NSString stringWithFormat:@"%u", p.pageIns])];
    [rows addObject:CNRow(@"Copy-on-write faults", [NSString stringWithFormat:@"%u", p.cowFaults])];
    [rows addObject:CNRow(@"Was throttled", p.wasThrottled ? @"Yes" : @"No")];
    [rows addObject:CNRow(@"Did throttle", p.didThrottle ? @"Yes" : @"No")];
    [rows addObject:CNRow(@"Latency QoS", CNQoSName(p.latencyQoS))];
    memory.rows = rows;
    [sections addObject:memory];

    CNProcDetailSection *cpu = [CNProcDetailSection new];
    cpu.title = @"CPU Time";
    rows = [NSMutableArray array];
    [rows addObject:CNRow(@"User time", CNTicksString(p.userTimeTicks))];
    [rows addObject:CNRow(@"System time", CNTicksString(p.systemTimeTicks))];
    [rows addObject:CNRow(@"Total", CNTicksString(p.userTimeTicks + p.systemTimeTicks))];
    cpu.rows = rows;
    [sections addObject:cpu];

    if (p.io) {
        AppDump27ProcessIO *io = p.io;
        CNProcDetailSection *ioSection = [CNProcDetailSection new];
        ioSection.title = @"I/O";
        rows = [NSMutableArray array];
        [rows addObject:CNRow(@"Disk reads", CNCountAndBytes(io.diskReadsCount, io.diskReadsBytes))];
        [rows addObject:CNRow(@"Disk writes", CNCountAndBytes(io.diskWritesCount, io.diskWritesBytes))];
        [rows addObject:CNRow(@"Paging", CNCountAndBytes(io.pagingCount, io.pagingBytes))];
        [rows addObject:CNRow(@"Non-paging", CNCountAndBytes(io.nonPagingCount, io.nonPagingBytes))];
        [rows addObject:CNRow(@"Data", CNCountAndBytes(io.dataCount, io.dataBytes))];
        [rows addObject:CNRow(@"Metadata", CNCountAndBytes(io.metadataCount, io.metadataBytes))];
        ioSection.rows = rows;
        ioSection.footer = @"Cumulative for the lifetime of this process.";
        [sections addObject:ioSection];

        CNProcDetailSection *priority = [CNProcDetailSection new];
        priority.title = @"I/O Priority";
        rows = [NSMutableArray array];
        for (NSUInteger i = 0; i < io.priorityCounts.count && i < io.priorityBytes.count; ++i) {
            [rows addObject:CNRow([NSString stringWithFormat:@"Priority %lu", (unsigned long)i],
                CNCountAndBytes(io.priorityCounts[i].unsignedLongLongValue,
                                io.priorityBytes[i].unsignedLongLongValue))];
        }
        priority.rows = rows;
        [sections addObject:priority];
    }

    if (p.threads.count) {
        CNProcDetailSection *threadSection = [CNProcDetailSection new];
        threadSection.title = @"Threads";
        rows = [NSMutableArray array];
        NSUInteger shown = MIN(p.threads.count, (NSUInteger)128);
        for (NSUInteger i = 0; i < shown; ++i) {
            AppDump27ProcessThread *thread = p.threads[i];
            NSString *name = thread.name.length ? thread.name :
                [NSString stringWithFormat:@"Thread %llu", (unsigned long long)thread.threadID];
            NSString *value = [NSString stringWithFormat:
                AppDump27Localized(@"%@ · QoS %@ · priority %d/%d\nuser %.3f s · system %.3f s"),
                CNThreadStateName(thread.state), AppDump27Localized(CNQoSName(thread.effectiveQoS)),
                thread.basePriority, thread.scheduledPriority,
                CNTicksToSeconds(thread.userTimeTicks),
                CNTicksToSeconds(thread.systemTimeTicks)];
            [rows addObject:CNRow(name, value)];
        }
        threadSection.rows = rows;
        if (p.threads.count > shown) {
            threadSection.footer = [NSString stringWithFormat:
                @"Showing %lu of %lu live threads.", (unsigned long)shown,
                (unsigned long)p.threads.count];
        }
        [sections addObject:threadSection];
    }
    return sections;
}

#pragma mark Detail table

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
    return (NSInteger)self.sections.count;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    return (NSInteger)self.sections[(NSUInteger)section].rows.count;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
    return AppDump27Localized(self.sections[(NSUInteger)section].title);
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section
{
    return AppDump27Localized(self.sections[(NSUInteger)section].footer);
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath
{
    CNProcDetailCell *cell = [tableView dequeueReusableCellWithIdentifier:@"detail"];
    if (!cell) cell = [[CNProcDetailCell alloc] initWithStyle:UITableViewCellStyleDefault
                                            reuseIdentifier:@"detail"];
    CNProcDetailRow *row = self.sections[(NSUInteger)indexPath.section]
        .rows[(NSUInteger)indexPath.row];
    cell.fieldLabel.text = row.title;
    cell.valueLabel.text = row.value;
    return cell;
}

@end
