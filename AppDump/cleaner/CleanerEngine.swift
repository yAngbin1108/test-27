//
//  CleanerEngine.swift
//  AppDump
//
//  清理引擎。扫描 / 清理流程与 3106 的 CleanerView 一一对应：
//  同样的扫描顺序（catalog → API → 文件系统 → MHA 候选）、同样的去重、
//  同样的节流发布、同样的三阶段确认闸门、同样的历史记录格式。
//  唯一不同的是这里不再直接改 UI 状态以外的东西，文案换成 AppDump 的中文。
//

import Foundation
import UIKit
import Combine

struct CleanerAppRecord: Identifiable {
    let app: InstalledApp
    let usage: LimitedCleanerUsage

    var id: String { app.bundleID }
    var isIdentified: Bool {
        ContainerPresentationPolicy.isIdentified(bundleID: app.bundleID)
    }
}

final class CleanerEngine: ObservableObject {
    @Published private(set) var records: [CleanerAppRecord] = []
    @Published private(set) var isScanning = false
    @Published private(set) var isCleaning = false
    @Published private(set) var scannedAppCount = 0
    @Published private(set) var cleaningProgressText = ""
    @Published private(set) var crashSummary: CrashLogSummary?
    @Published private(set) var isCrashBusy = false
    @Published private(set) var history: [CleanerHistoryEntry] = []
    @Published var selectedBundleIDs = Set<String>()

    /// 三阶段确认闸门，和 3106 一样由引擎持有，UI 无法跳过。
    let confirmationGate = CleanerSafetyPolicy.ConfirmationGate()

    private var hasLoaded = false
    private var scanID = UUID()

    // MARK: - 基础数据

    var sortedRecords: [CleanerAppRecord] {
        records.sorted {
            $0.app.displayName.localizedCaseInsensitiveCompare($1.app.displayName) == .orderedAscending
        }
    }

    var totalAvailableBytes: Int64 {
        records.reduce(0) { $0 + $1.usage.totalBytes }
    }

    var selectedBytes: Int64 {
        records.reduce(0) { result, record in
            result + (selectedBundleIDs.contains(record.id) ? record.usage.totalBytes : 0)
        }
    }

    var totalFreedBytes: Int64 {
        CleanerHistory.totalFreedBytes(in: history)
    }

    var isBusy: Bool { isScanning || isCleaning }

    // MARK: - 排序 / 选择

    func displayRecords(order: CleanerSortOrder, query: String) -> [CleanerAppRecord] {
        var matching = records
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            matching = matching.filter {
                $0.app.displayName.localizedCaseInsensitiveContains(trimmed)
                    || $0.app.bundleID.lowercased().contains(trimmed.lowercased())
            }
        }
        return CleanerCatalog.sorted(
            matching,
            order: order,
            size: { $0.usage.totalBytes },
            displayName: { $0.app.displayName },
            stableID: { $0.id }
        )
    }

    func selectAllVisible(_ bundleIDs: [String]) {
        selectedBundleIDs = CleanerCatalog.selectingAllVisible(
            bundleIDs,
            preserving: selectedBundleIDs
        )
    }

    func clearSelection() {
        selectedBundleIDs.removeAll()
    }

    func toggleSelection(_ bundleID: String) {
        guard ContainerPresentationPolicy.isIdentified(bundleID: bundleID) else { return }
        if selectedBundleIDs.contains(bundleID) {
            selectedBundleIDs.remove(bundleID)
        } else {
            selectedBundleIDs.insert(bundleID)
        }
    }

    // MARK: - 扫描

    func loadIfNeeded() {
        guard !hasLoaded else { return }
        hasLoaded = true
        reload()
        loadCrashLogs()
        history = CleanerHistory.loadEntries()
    }

    func reload(refreshLaunchServices: Bool = false) {
        guard !isBusy else { return }
        if refreshLaunchServices {
            ContainerStore.refreshLaunchServicesSnapshot()
        }
        let requestID = UUID()
        scanID = requestID
        isScanning = true
        scannedAppCount = 0
        selectedBundleIDs.removeAll()
        records.removeAll()

        DispatchQueue.global(qos: .userInitiated).async {
            var scannedBundleIDs = Set<String>()
            var examinedBundleIDs = Set<String>()
            var discoveredRecords: [CleanerAppRecord] = []
            var processedCount = 0
            var lastPublishAt = Date.distantPast

            func publish(force: Bool = false) {
                // 每次应用都发布会在几百个应用时把主队列刷满；
                // 节流到每秒几次，批次结束时再强制刷新一次。
                let now = Date()
                guard force || now.timeIntervalSince(lastPublishAt) >= 0.25 else {
                    return
                }
                lastPublishAt = now
                let snapshot = discoveredRecords.sorted {
                    $0.app.displayName.localizedCaseInsensitiveCompare($1.app.displayName) == .orderedAscending
                }
                let count = processedCount
                DispatchQueue.main.async {
                    guard self.scanID == requestID else { return }
                    self.records = snapshot
                    self.scannedAppCount = count
                }
            }

            func scanNewApps(_ applications: [InstalledApp]) {
                let metadata = Dictionary(
                    applications.map {
                        ($0.bundleID, $0)
                    },
                    uniquingKeysWith: { first, _ in first }
                )
                let catalogApplications = applications.map {
                    CleanerResolvedApplication(
                        bundleID: $0.bundleID,
                        name: $0.name,
                        containerPath: $0.containerPath,
                        version: $0.version
                    )
                }
                _ = CleanerCatalog.scanNewApplications(
                    catalogApplications,
                    scannedBundleIDs: &scannedBundleIDs,
                    // 未识别的容器也照扫：它们同样是真实的应用数据，
                    // 列表里显示锁图标、不能勾选清理。
                    shouldIncludeBundleID: { _ in true },
                    activateContainer: { application in
                        if ContainerStore.isApplicationContainerPath(application.containerPath) {
                            return application.containerPath
                        }
                        if let resolved = ContainerStore.resolveAppContainerPath(
                            bundleID: application.bundleID
                        ), ContainerStore.isApplicationContainerPath(resolved) {
                            return resolved
                        }
                        return nil
                    },
                    isValidContainerPath: ContainerStore.isApplicationContainerPath,
                    usageForContainer: { containerPath in
                        do {
                            return try LimitedCleanerService.scan(
                                containerURL: URL(fileURLWithPath: containerPath, isDirectory: true),
                                rootValidator: { ContainerStore.isApplicationContainerPath($0.path) }
                            )
                        } catch {
                            log("cleaner: scan failed \(containerPath) error=\(error)")
                            return nil
                        }
                    },
                    onApplication: { bundleID in
                        guard examinedBundleIDs.insert(bundleID).inserted else { return }
                        processedCount = examinedBundleIDs.count
                        publish()
                    },
                    onRecord: { record in
                        let original = metadata[record.bundleID]
                        let resolvedApp = InstalledApp(
                            bundleID: record.bundleID,
                            name: record.application.name,
                            containerPath: record.containerPath,
                            version: record.application.version,
                            icon: original?.icon
                        )
                        discoveredRecords.append(
                            CleanerAppRecord(app: resolvedApp, usage: record.usage)
                        )
                    }
                )
                publish(force: true)
            }

            let catalogApps = ContainerStore.installedAppsFromCatalog()
            if !catalogApps.isEmpty {
                log("cleaner: catalog fast path \(catalogApps.count) apps")
                scanNewApps(catalogApps)
            }

            let apiApps = ContainerStore.installedAppsFromAPI()
            let dynamicIdentifiers = catalogApps.isEmpty
                ? ContainerStore.dynamicAppIdentifiers()
                : []
            let mcmApps = catalogApps.isEmpty
                ? ContainerStore.installedAppsFromMCM(identifiers: dynamicIdentifiers)
                : []
            scanNewApps(apiApps + mcmApps)

            let launchServicesIdentifiers: [String] = catalogApps.isEmpty
                ? ContainerStore.launchServicesStoreIdentifiers()
                : Array(Set(catalogApps.map(\.bundleID)))

            // MCM/LS 在签名容器里可能为空：直接枚举应用数据根目录，
            // 再按容器索引反查身份，和 App Data 页一致。
            let knownAppsByBundleID = Dictionary(
                (apiApps + mcmApps).map { ($0.bundleID, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            let resolvedFilesystemApps: [InstalledApp]
            if catalogApps.isEmpty {
                let token = ScanToken()
                resolvedFilesystemApps = ContainerStore.containersFromFilesystem(token: token) { _, _ in }
                    .map {
                        ContainerStore.inferredApp(
                            for: $0,
                            knownAppsByBundleID: knownAppsByBundleID,
                            launchServicesIdentifiers: Set(launchServicesIdentifiers)
                        ) ?? $0
                    }
            } else {
                resolvedFilesystemApps = []
            }
            scanNewApps(resolvedFilesystemApps)

            let candidates = catalogApps.isEmpty ? MHAIdentifierCatalog.identifiers(
                dynamic: dynamicIdentifiers,
                installed: apiApps.map(\.bundleID),
                research: ContainerStore.researchAppIdentifiers,
                custom: [],
                launchServices: launchServicesIdentifiers
            ) : []
            log("cleaner: resolving \(candidates.count) MHA-C2 bundle candidates")
            let mhaApps = ContainerStore.installedAppsFromMHACandidates(
                identifiers: candidates
            ) { progressiveApps in
                scanNewApps(progressiveApps)
            }
            scanNewApps(mhaApps)
            log("cleaner: scan finished apps=\(scannedBundleIDs.count) records=\(discoveredRecords.count)")
            publish(force: true)

            DispatchQueue.main.async {
                guard self.scanID == requestID else { return }
                self.isScanning = false
                log(
                    "cleaner: scan complete bundles=\(processedCount) " +
                        "reclaimableApps=\(discoveredRecords.count)"
                )
            }
        }
    }

    // MARK: - 清理

    /// 三阶段闸门通过后才允许真正开清。返回是否放行。
    @discardableResult
    func authorizeClean() -> Bool {
        let operationID = UUID().uuidString
        guard confirmationGate.begin(operationID: operationID),
              confirmationGate.acknowledgeScope(operationID: operationID),
              confirmationGate.authorize(operationID: operationID) else {
            confirmationGate.cancel()
            return false
        }
        confirmationGate.finish(operationID: operationID)
        return true
    }

    func cleanSelectedApps(completion: @escaping (String) -> Void) {
        guard !isBusy else { return }
        let selectedRecords = records.filter { selectedBundleIDs.contains($0.id) }
        guard !selectedRecords.isEmpty else { return }
        isCleaning = true
        cleaningProgressText = ""

        DispatchQueue.global(qos: .userInitiated).async {
            var updatedUsage: [String: LimitedCleanerUsage] = [:]
            var freedBytes: Int64 = 0
            var removedItems = 0
            var failedItems = 0
            var skippedProtectedItems = 0
            var unavailableApps = 0
            let totalSelected = selectedRecords.count
            var processedIndex = 0
            var lastProgressPublish = Date.distantPast

            for record in selectedRecords {
                processedIndex += 1
                // 逐应用进度节流：大应用清理要几分钟，只有一个转圈会被当成卡死。
                let now = Date()
                if now.timeIntervalSince(lastProgressPublish) >= 0.5 {
                    lastProgressPublish = now
                    let progressText = "正在清理 \(processedIndex)/\(totalSelected)：" +
                        "已释放 \(ByteCountFormatter.string(fromByteCount: freedBytes, countStyle: .file))" +
                        "（\(record.app.displayName)）"
                    DispatchQueue.main.async {
                        self.cleaningProgressText = progressText
                    }
                }
                // 扫描时已经解析到确切容器；按 bundle id 重新解析在
                // MCM 不可用时必然失败。
                let containerPath: String
                if ContainerStore.isApplicationContainerPath(record.app.containerPath) {
                    containerPath = record.app.containerPath
                } else if let resolved = ContainerStore.resolveAppContainerPath(
                    bundleID: record.app.bundleID
                ) {
                    containerPath = resolved
                } else {
                    unavailableApps += 1
                    log("cleaner: bundle unavailable \(record.app.bundleID)")
                    continue
                }
                log("cleaner: cleaning \(record.app.bundleID) at \(containerPath)")

                do {
                    let result = try LimitedCleanerService.clean(
                        containerURL: URL(fileURLWithPath: containerPath, isDirectory: true),
                        rootValidator: { ContainerStore.isApplicationContainerPath($0.path) }
                    )
                    updatedUsage[record.id] = result.after
                    freedBytes += result.freedBytes
                    removedItems += result.removedItemCount
                    failedItems += result.failedItemCount
                    skippedProtectedItems += result.skippedProtectedItemCount
                    log(
                        "cleaner: cleaned \(record.app.bundleID) " +
                            "freed=\(result.freedBytes) removed=\(result.removedItemCount) " +
                            "failed=\(result.failedItemCount)"
                    )
                } catch {
                    unavailableApps += 1
                    log("cleaner: failed \(record.app.bundleID) error=\(error)")
                }
            }

            var resultMessage = "已释放 \(ByteCountFormatter.string(fromByteCount: freedBytes, countStyle: .file))" +
                "，删除 \(removedItems) 项，\(failedItems + unavailableApps) 项未完成。"
            if skippedProtectedItems > 0 {
                resultMessage += "\n另有 \(skippedProtectedItems) 项被保护目录占用，已跳过。"
            }
            let cleanedCount = selectedRecords.count - unavailableApps
            let historyEntry = CleanerHistoryEntry(
                cleanedAppCount: max(0, cleanedCount),
                failedItemCount: failedItems + unavailableApps,
                freedBytes: freedBytes
            )
            DispatchQueue.main.async {
                self.records = self.records.compactMap { record in
                    guard let usage = updatedUsage[record.id] else { return record }
                    guard usage.totalBytes > 0 else { return nil }
                    return CleanerAppRecord(app: record.app, usage: usage)
                }
                self.cleaningProgressText = ""
                self.selectedBundleIDs.removeAll()
                self.history = CleanerHistory.record(historyEntry)
                globallogger.log(
                    "(cleaner) apps=\(historyEntry.cleanedAppCount) freed=\(historyEntry.totalFreedBytes)"
                )
                self.isCleaning = false
                completion(resultMessage)
            }
        }
    }

    // MARK: - 崩溃日志

    func loadCrashLogs() {
        DispatchQueue.global(qos: .utility).async {
            let summary = CrashLogCleaner.scan()
            DispatchQueue.main.async {
                self.crashSummary = summary
            }
        }
    }

    func cleanCrashLogs(completion: @escaping (String) -> Void) {
        isCrashBusy = true
        DispatchQueue.global(qos: .userInitiated).async {
            let result = CrashLogCleaner.clean()
            let summary = CrashLogCleaner.scan()
            DispatchQueue.main.async {
                self.isCrashBusy = false
                self.crashSummary = summary
                completion(
                    "已删除 \(result.removed) 个崩溃日志，释放 " +
                        "\(ByteCountFormatter.string(fromByteCount: result.freedBytes, countStyle: .file))" +
                        "，\(result.failed) 个失败。"
                )
            }
        }
    }
}
