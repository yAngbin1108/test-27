//
//  CleanerHost.swift
//  AppDump
//
//  3106 Cleaner 的宿主适配层。
//
//  清理功能本身（LimitedCleanerService / CleanerSafetyPolicy /
//  CleanerMeasureCache / CleanerCatalog / CleanerHistory / CrashLogCleaner /
//  AdLockSentinel / ContainerBrowserLogic）是原样搬过来的，一行逻辑都没改。
//  这些文件依赖 3106 自己的平台层（ContainerStore、SandboxAccess、
//  LaunchServicesStore、全局 log）。本文件只把这些“宿主接口”接到 AppDump
//  已有的沙箱逃逸 / VFS 文件访问能力上：
//
//    * 应用/容器枚举  → vfsfs.listappbundles() + 数据容器元数据 plist，
//      与 3106 的 LaunchServices 快照等价（bundleID ↔ 容器路径 ↔ 名称/图标）
//    * 授权句柄        → 3106 在 iOS 17/18 内核后端下 grant 恒为 -1（无需授权），
//      AppDump 的沙箱逃逸 / VFS 同理，所以这里保持同一语义
//    * 路径包含判断    → 原样复制 LaunchServicesStore.isPath / 路径归一化
//

import Foundation
import UIKit
import Darwin

// MARK: - 全局日志

/// 3106 的核心代码里到处是 `log("cleaner: ...")`。AppDump 用 globallogger。
/// 这里提供一个同名入口，保证搬过来的文件一行都不用改。
func log(_ message: String) {
    globallogger.log(message)
}

// MARK: - 扫描取消令牌

/// 与 3106 Pathleak.swift 中的 ScanToken 完全一致。
final class ScanToken {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
}

// MARK: - 路径工具

/// 只保留清理流程用到的两个函数，实现与 3106 LaunchServicesStore 完全一致。
enum LaunchServicesStore {
    /// `/var/...` 与 `/private/var/...` 视为同一棵树。
    static func canonicalContainerPath(_ rawPath: String) -> String {
        var path = rawPath
        while path.count > 1 && path.hasSuffix("/") {
            path.removeLast()
        }
        if path == "/var" || path.hasPrefix("/var/") {
            path = "/private" + path
        }
        return path
    }

    static func isPath(_ candidate: String, containedIn root: String) -> Bool {
        let rootPath = canonicalContainerPath(root)
        let candidatePath = canonicalContainerPath(candidate)
        return candidatePath == rootPath || candidatePath.hasPrefix(rootPath + "/")
    }
}

// MARK: - 沙箱授权

/// 3106 在 kernel 后端下 grant 返回 -1（表示“不需要授权”），release 是空操作。
/// AppDump 用内核读写 + 沙箱逃逸 / VFS 直接访问文件系统，同样是全局生效的，
/// 所以这里保持相同的返回值，清理逻辑里的 `if grant >= 0` 分支自然跳过。
enum SandboxAccess {
    static func release(_ handle: Int64) {
        guard handle >= 0 else { return }
    }
}

// MARK: - 应用 / 容器目录

struct InstalledApp: Identifiable, Hashable {
    let bundleID: String
    let name: String
    let containerPath: String
    let version: String
    let icon: UIImage?

    var id: String { bundleID }
    var displayName: String {
        AppDisplayNamePolicy.resolve(bundleID: bundleID, candidates: [name])
    }

    static func == (lhs: InstalledApp, rhs: InstalledApp) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

enum ContainerStore {
    static let appDataRoot = "/var/mobile/Containers/Data/Application"
    static let systemDataRoot = "/var/mobile/Containers/Data/System"

    /// 与 3106 完全相同的内置研究列表（供 MHA 候选解析使用）。
    static let researchAppIdentifiers = [
        "com.apple.mobilesafari", "com.apple.mobilenotes", "com.apple.Maps",
        "com.apple.facetime", "com.apple.iBooks", "com.apple.podcasts",
        "com.apple.PosterBoard", "com.apple.mobilemail", "com.apple.weather",
        "com.apple.camera", "com.apple.Health", "com.apple.Fitness",
        "com.apple.tips", "com.apple.Passbook", "com.apple.reminders",
        "com.apple.stocks", "com.apple.news", "com.apple.Home", "com.apple.tv",
        "com.apple.shortcuts", "com.apple.freeform", "com.apple.calculator",
        "com.apple.MobileSMS", "com.apple.InCallService", "com.apple.Preferences",
        "com.apple.springboard", "com.apple.Photos", "com.apple.AppStore",
        "com.apple.Music", "com.apple.Bridge", "com.apple.Clock",
        "com.apple.VoiceMemos", "com.apple.Translate", "com.apple.measure",
        "com.apple.compass", "com.apple.Magnifier", "com.apple.DocumentsApp",
    ]

    // MARK: 路径

    /// 与 3106 ContainerStore 完全相同。
    static func canonicalLookupPath(_ path: String) -> String {
        let clean = path.hasSuffix("/") && path.count > 1 ? String(path.dropLast()) : path
        if clean == "/var" || clean.hasPrefix("/var/") {
            return "/private" + clean
        }
        return clean
    }

    /// 与 3106 ContainerStore 完全相同：必须是数据容器根目录下的 UUID 目录。
    static func isApplicationContainerPath(_ path: String) -> Bool {
        let canonicalRoot = ContainerDiscoveryMerger.canonicalPath(appDataRoot)
        let canonicalPath = ContainerDiscoveryMerger.canonicalPath(path)
        guard canonicalPath.hasPrefix(canonicalRoot + "/") else { return false }
        return UUID(uuidString: (canonicalPath as NSString).lastPathComponent) != nil
    }

    // MARK: 目录遍历（FileManager + VFS 双通道）

    /// 列目录：先走 FileManager（沙箱逃逸生效时可用），失败再走 VFS。
    /// 与 vfsfs / 文件管理器用的是同一条通道，语义与 3106 的
    /// `enumerateDirectories` 一致（只列目录项名字）。
    static func enumerateDirectories(
        path: String,
        maxInode: Int64 = 2_000_000,
        token: ScanToken? = nil,
        progress: ((Int64, Int64) -> Void)? = nil
    ) -> [String] {
        let clean = path.hasSuffix("/") ? String(path.dropLast()) : path
        guard clean.hasPrefix("/") else { return [] }
        if token?.isCancelled == true { return [] }

        if let names = try? FileManager.default.contentsOfDirectory(atPath: clean), !names.isEmpty {
            return names.map { (clean as NSString).appendingPathComponent($0) }
        }
        let vfsok = AppDumpmgr.shared.vfsready
        let sbxok = AppDumpmgr.shared.sbxready
        guard vfsok || sbxok else { return [] }
        guard let listed = AppDumpmgr.shared.vfslistdir(path: clean), !listed.isEmpty else {
            return []
        }
        return listed.map { (clean as NSString).appendingPathComponent($0.name) }
    }

    // MARK: 容器元数据

    /// 与 3106 ContainerStore.readContainerMetadata 语义一致：
    /// 读 `.com.apple.mobile_container_manager.metadata.plist`。
    static func readContainerMetadata(containerPath: String) -> ContainerMetadata? {
        let path = (containerPath as NSString)
            .appendingPathComponent(".com.apple.mobile_container_manager.metadata.plist")
        var data: Data?
        if let direct = try? Data(contentsOf: URL(fileURLWithPath: path)) {
            data = direct
        } else if let vfs = AppDumpmgr.shared.vfsread(path: path, maxSize: 256 * 1024) {
            data = vfs
        }
        guard let data,
              let plist = try? PropertyListSerialization.propertyList(
                from: data, options: [], format: nil
              ) as? [String: Any] else {
            return nil
        }
        guard let bundleID = plist["MCMMetadataIdentifier"] as? String else { return nil }
        let displayName = plist["MCMMetadataDisplayName"] as? String ?? ""
        return ContainerMetadata(bundleID: bundleID, displayName: displayName)
    }

    // MARK: 授权（AppDump 无需逐目录授权）

    static func grantContainerAccess(_ containerPath: String) -> Int64 {
        -1
    }

    // MARK: 应用清单（对应 3106 的 LaunchServices 目录快照）

    private static let indexLock = NSLock()
    private static var cachedApps: [InstalledApp]?
    private static var cachedContainers: [String: String]?
    private static var cachedAt: Date?
    private static let cacheTTL: TimeInterval = 10

    static func refreshLaunchServicesSnapshot() {
        indexLock.lock()
        cachedApps = nil
        cachedContainers = nil
        cachedAt = nil
        indexLock.unlock()
    }

    /// 数据容器索引：bundleID → 容器路径。
    /// 与 3106 的 LaunchServices 快照等价，只是来源换成「枚举数据容器根目录 +
    /// 读 MCM 元数据」：一遍扫完，不做 N 次全量查找。
    static func containerMap(refresh: Bool = false) -> [String: String] {
        indexLock.lock()
        if !refresh,
           let map = cachedContainers,
           let at = cachedAt,
           Date().timeIntervalSince(at) < cacheTTL {
            indexLock.unlock()
            return map
        }
        indexLock.unlock()

        var map: [String: String] = [:]
        for dir in enumerateDirectories(path: appDataRoot) {
            let uuid = (dir as NSString).lastPathComponent
            guard UUID(uuidString: uuid) != nil else { continue }
            guard let metadata = readContainerMetadata(containerPath: dir) else { continue }
            let bundleID = metadata.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
                  !bundleID.hasPrefix("systemgroup.") else { continue }
            if map[bundleID] == nil { map[bundleID] = dir }
        }
        log("cleaner: container index \(map.count) containers")

        indexLock.lock()
        cachedContainers = map
        if cachedAt == nil { cachedAt = Date() }
        indexLock.unlock()
        return map
    }

    /// AppDump 侧的应用清单：bundle 目录（Info.plist + 图标）与数据容器
    /// （MCM 元数据）配对。等价于 3106 里 LaunchServices 快照给出的
    /// bundleID ↔ containerPath ↔ displayName 三元组。
    static func appIndex(refresh: Bool = false) -> [String: InstalledApp] {
        indexLock.lock()
        if !refresh,
           let apps = cachedApps,
           let at = cachedAt,
           Date().timeIntervalSince(at) < cacheTTL {
            indexLock.unlock()
            return Dictionary(uniqueKeysWithValues: apps.map { ($0.bundleID, $0) })
        }
        indexLock.unlock()

        let containers = containerMap(refresh: refresh)
        let bundles = vfsfs.listappbundles()
        var apps: [InstalledApp] = []
        apps.reserveCapacity(bundles.count)
        for bundle in bundles where !bundle.bundleid.isEmpty {
            guard let container = containers[bundle.bundleid] else { continue }
            let name = AppDisplayNamePolicy.resolve(
                bundleID: bundle.bundleid,
                candidates: [bundle.name]
            )
            apps.append(InstalledApp(
                bundleID: bundle.bundleid,
                name: name,
                containerPath: container,
                version: "",
                icon: bundle.icon
            ))
        }
        log("cleaner: app index \(apps.count)/\(bundles.count) apps with data container")

        indexLock.lock()
        cachedApps = apps
        cachedAt = Date()
        indexLock.unlock()
        return Dictionary(apps.map { ($0.bundleID, $0) }, uniquingKeysWith: { first, _ in first })
    }

    /// 3106 的“快速路径”：LaunchServices 缓存目录一次性给出全部应用。
    static func installedAppsFromCatalog(
        refresh: Bool = false,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] {
        Array(appIndex(refresh: refresh).values)
    }

    /// AppDump 不区分 API / MCM 两条来源：清单已在 appIndex 里合并。
    static func installedAppsFromAPI() -> [InstalledApp] { [] }
    static func dynamicAppIdentifiers() -> [String] { [] }
    static func installedAppsFromMCM(
        identifiers: [String]? = nil,
        bundleMetadata: [String: ApplicationBundleMetadata] = [:]
    ) -> [InstalledApp] { [] }
    static func launchServicesStoreIdentifiers() -> [String] { [] }

    static func installedAppsFromMHACandidates(
        identifiers: [String],
        bundleMetadata: [String: ApplicationBundleMetadata] = [:],
        progress: (([InstalledApp]) -> Void)? = nil
    ) -> [InstalledApp] {
        let index = appIndex()
        var apps: [InstalledApp] = []
        for bundleID in identifiers {
            if let app = index[bundleID] { apps.append(app) }
        }
        if !apps.isEmpty { progress?(apps) }
        return apps
    }

    static func resolveAppContainerPath(bundleID: String) -> String? {
        guard ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID) else {
            return nil
        }
        if let app = appIndex()[bundleID], isApplicationContainerPath(app.containerPath) {
            return app.containerPath
        }
        if let container = containerMap()[bundleID],
           isApplicationContainerPath(container) {
            return container
        }
        guard let container = vfsfs.datacontainerPath(for: bundleID),
              isApplicationContainerPath(container) else {
            return nil
        }
        return container
    }

    static func resolveAppContainerPathByMetadataScan(bundleID: String) -> String? {
        for dir in enumerateDirectories(path: appDataRoot) {
            guard UUID(uuidString: (dir as NSString).lastPathComponent) != nil else { continue }
            guard let metadata = readContainerMetadata(containerPath: dir),
                  metadata.bundleID == bundleID else { continue }
            let canonical = ContainerDiscoveryMerger.canonicalPath(dir)
            guard isApplicationContainerPath(canonical) else { continue }
            return canonical
        }
        return nil
    }

    /// 文件系统兜底：直接枚举数据容器根目录，靠 MCM 元数据取身份；
    /// 认不出来的容器保留为 UUID 记录（不可勾选），与 3106 一致。
    static func containersFromFilesystem(
        refresh: Bool = false,
        token: ScanToken? = nil,
        progress: ((Int64, Int64) -> Void)? = nil
    ) -> [InstalledApp] {
        let dirs = enumerateDirectories(
            path: appDataRoot,
            token: token,
            progress: progress
        )
        if token?.isCancelled == true { return [] }
        let apps = dirs.compactMap { dir -> InstalledApp? in
            let uuid = (dir as NSString).lastPathComponent
            guard UUID(uuidString: uuid) != nil else { return nil }
            let fallback = ContainerIdentityResolver.fallbackIdentity(containerPath: dir)
            return InstalledApp(
                bundleID: fallback.bundleID,
                name: fallback.displayName,
                containerPath: dir,
                version: "",
                icon: nil
            )
        }
        log("cleaner: filesystem accepted \(apps.count)/\(dirs.count) app containers")
        return apps
    }

    static func inferredApp(
        for fallback: InstalledApp,
        knownAppsByBundleID: [String: InstalledApp],
        launchServicesIdentifiers: Set<String>
    ) -> InstalledApp? {
        guard UUID(uuidString: fallback.bundleID) != nil else { return fallback }

        if let metadata = readContainerMetadata(containerPath: fallback.containerPath) {
            let bundleID = metadata.bundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            if ContainerBundleCandidateResolver.isValidBundleIdentifier(bundleID),
               !bundleID.hasPrefix("systemgroup.") {
                if let known = knownAppsByBundleID[bundleID] {
                    return InstalledApp(
                        bundleID: bundleID,
                        name: known.name,
                        containerPath: fallback.containerPath,
                        version: known.version,
                        icon: known.icon
                    )
                }
                let resolvedName = metadata.displayName.isEmpty ? bundleID : metadata.displayName
                return InstalledApp(
                    bundleID: bundleID,
                    name: resolvedName,
                    containerPath: fallback.containerPath,
                    version: "",
                    icon: nil
                )
            }
        }

        let libraryPath = (fallback.containerPath as NSString).appendingPathComponent("Library")
        let savedStatePath = (libraryPath as NSString).appendingPathComponent("Saved Application State")
        let preferencesPath = (libraryPath as NSString).appendingPathComponent("Preferences")
        let savedStates = (try? FileManager.default.contentsOfDirectory(atPath: savedStatePath)) ?? []
        let preferences = (try? FileManager.default.contentsOfDirectory(atPath: preferencesPath)) ?? []
        let candidates = ContainerBundleCandidateResolver.candidates(
            savedStateNames: savedStates,
            preferenceFileNames: preferences
        )
        for bundleID in candidates {
            if let known = knownAppsByBundleID[bundleID] {
                return InstalledApp(
                    bundleID: bundleID,
                    name: known.name,
                    containerPath: fallback.containerPath,
                    version: known.version,
                    icon: known.icon
                )
            }
        }
        guard let bundleID = ContainerBundleCandidateResolver.confirmedCandidate(
            candidates: candidates,
            launchServicesIdentifiers: launchServicesIdentifiers
        ) else {
            return nil
        }
        return InstalledApp(
            bundleID: bundleID,
            name: bundleID,
            containerPath: fallback.containerPath,
            version: "",
            icon: nil
        )
    }
}
