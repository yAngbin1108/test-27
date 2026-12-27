//
//  AppDump.swift
//  AppDump
//
//  Created by ruter on 23.03.26.
//

import SwiftUI
import UniformTypeIdentifiers

enum taboptions {
    case kernel, decrypt, files, cleaner, logs, tools
}

let g_isunsupported: Bool = isunsupported()
var weonadebugbuild_pjbweouttahereexclamationmark: Bool = false

@main
struct AppDumpApp: App {
    @StateObject private var mgr = AppDumpmgr.shared
    @Environment(\.scenePhase) var scenephase
    @AppStorage("keepAlive") private var keepalive: Bool = false
    @AppStorage("showFMInTabs") private var showfmintabs: Bool = true
    @AppStorage("showCleanerInTabs") private var showcleanerintabs: Bool = false
    @AppStorage("logsdisplaymode") private var logsdisplaymode: logsdisplaymode = .toolbar
    @State private var selectedtab: taboptions = .kernel

    init() {
        #if DEBUG
        weonadebugbuild_pjbweouttahereexclamationmark = true
        #endif

        // fix file picker
        let fixMethod = class_getInstanceMethod(UIDocumentPickerViewController.self, #selector(UIDocumentPickerViewController.fix_init(forOpeningContentTypes:asCopy:)))!
        let origMethod = class_getInstanceMethod(UIDocumentPickerViewController.self, #selector(UIDocumentPickerViewController.init(forOpeningContentTypes:asCopy:)))!
        method_exchangeImplementations(origMethod, fixMethod)

        if keepalive {
            toggleka()
        }

        globallogger.capture()
    }

    var body: some Scene {
        WindowGroup {
            TabView(selection: $selectedtab) {
                // kernel read write + system init
                ContentView()
                    .tabItem {
                        Image(systemName: "wrench.and.screwdriver.fill")
                    }
                    .tag(taboptions.kernel)

                // app decrypt
                DecryptView()
                    .tabItem {
                        Image(systemName: "lock.open.fill")
                    }
                    .tag(taboptions.decrypt)

                // permissions / paste / IDFA / install limits
                ToolsView()
                    .tabItem {
                        Image(systemName: "shield.lefthalf.filled")
                    }
                    .tag(taboptions.tools)

                // file manager
                if showfmintabs {
                    SantanderView(startPath: "/")
                        .tabItem {
                            Image(systemName: "folder.fill")
                        }
                        .tag(taboptions.files)
                }

                // 清理（默认不在标签页显示，设置里可开）
                if showcleanerintabs {
                    CleanerView()
                        .tabItem {
                            Image(systemName: "trash.fill")
                        }
                        .tag(taboptions.cleaner)
                }

                if logsdisplaymode == .tabs {
                    LogsView(logger: globallogger)
                        .tabItem {
                            Image(systemName: "terminal")
                        }
                        .tag(taboptions.logs)
                }
            }
            .environmentObject(mgr)
            .sheet(isPresented: Binding(
                get: { logsdisplaymode == .toolbar && mgr.showLogs },
                set: { mgr.showLogs = $0 }
            )) {
                LogsView(logger: globallogger)
            }
            .onAppear {
                if !isunsupported() {
                    // 27 版的偏移全部来自远端签名 profile（由 ios27profile.swift 拉取并验签）。
                    // 先同步取/验（缓存命中则纯本地），再初始化偏移 —— 顺序与上游一致：
                    // profile → offsets_init() → init_offsets()。
                    DispatchQueue.global(qos: .userInitiated).async {
                        _ = IOS27ProfileStore.load()
                        DispatchQueue.main.async {
                            offsets_init()
                            init_offsets()
                            // 27 版的偏移全部来自签名 profile：profile 应用成功即视为
                            // 有偏移（不再需要 XPF 解析 kernelcache）。
                            if !AppDump27_profile_ready() {
                                // 兜底：老路径（无 profile 时尝试 kernelcache 解析），
                                // 正常情况下不会走到。
                                _ = emergencyfixfunctiontobereplacedlateronquestionmark()
                            }
                            mgr.hasOffsets = AppDump27_profile_ready()
                        }
                    }
                } else {
                    Alertinator.shared.alert(title: "This device is not supported!", body: "We apologize, but this device is currently not supported. Possible reasons: \n- You are on an unsupported iOS version (Supported: iOS 27.0 - iOS 27.2.1) \n- No signed offsets profile for this device/build \n- A debugger is attached.", actionLabel: "Exit App", action: { exitinator() })
                }
            }
            .onChange(of: scenephase, perform: handleScenePhase)
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willTerminateNotification)) { _ in
                mgr.terminateForLifecycle()
            }
        }
    }

    private func handleScenePhase(_ phase: ScenePhase) {
        switch phase {
        case .inactive:
            // 从多任务管理切走时 iOS 可能直接 SIGKILL（没有 background/willTerminate）。
            // 这里先恢复内核 socket queue + 关闭 carrier fd，避免进程被强杀时
            // 内核关闭带 fake mbuf 的 socket 触发 sbflush panic。
            mgr.suspendForBackground()

        case .background:
            globallogger.stopcapture()
            var bgTask = UIBackgroundTaskIdentifier.invalid
            bgTask = UIApplication.shared.beginBackgroundTask(withName: "AppDump27-lifecycle-suspend", expirationHandler: {
                if bgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(bgTask)
                    bgTask = .invalid
                }
            })
            mgr.suspendForBackground {
                if bgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(bgTask)
                    bgTask = .invalid
                }
            }

        case .active:
            globallogger.capture()
            mgr.resumeAfterBackground()

        @unknown default:
            break
        }
    }
}

// file picker fixes
extension UIDocumentPickerViewController {
    @objc func fix_init(forOpeningContentTypes contentTypes: [UTType], asCopy: Bool) -> UIDocumentPickerViewController {
        return fix_init(forOpeningContentTypes: contentTypes, asCopy: true)
    }
}

// make strings compatiable with errors
extension String: @retroactive Error {}
