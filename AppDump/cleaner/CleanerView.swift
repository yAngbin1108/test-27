//
//  CleanerView.swift
//  AppDump
//
//  清理标签页。UI 按 AppDump 自己的风格重写（List + HeaderLabel + 纯色卡片），
//  真正的扫描 / 清理全部交给 CleanerEngine（与 3106 完全相同的逻辑）。
//

import SwiftUI
import UIKit

struct CleanerView: View {
    @StateObject private var engine = CleanerEngine()
    @ObservedObject private var mgr = AppDumpmgr.shared

    @AppStorage("cleanerSortOrder") private var sortOrderRaw: String = CleanerSortOrder.largestFirst.rawValue
    @State private var searchText = ""
    @State private var showSettings = false

    @State private var showCleanConfirm = false
    @State private var showCleanResult = false
    @State private var cleanResultMessage = ""
    @State private var showCrashConfirm = false
    @State private var showCrashResult = false
    @State private var crashResultMessage = ""

    private var sortOrder: CleanerSortOrder {
        CleanerSortOrder(rawValue: sortOrderRaw) ?? .largestFirst
    }

    private var visibleRecords: [CleanerAppRecord] {
        engine.displayRecords(order: sortOrder, query: searchText)
    }

    private var visibleBundleIDs: [String] {
        visibleRecords.filter(\.isIdentified).map(\.id)
    }

    private var allVisibleSelected: Bool {
        !visibleBundleIDs.isEmpty && visibleBundleIDs.allSatisfy { engine.selectedBundleIDs.contains($0) }
    }

    var body: some View {
        NavigationStack {
            List {
                summarySection
                crashLogSection
                applicationsSection
            }
            .themedBackground()
            .navigationTitle("清理")
            .searchable(text: $searchText, prompt: "搜索应用")
            .toolbar { toolbarContent }
            .safeAreaInset(edge: .bottom) {
                if engine.isCleaning || engine.isScanning {
                    statusBar
                }
            }
            .onAppear { engine.loadIfNeeded() }
            .alert("确认清理？", isPresented: $showCleanConfirm) {
                Button("清理", role: .destructive) {
                    // 三阶段闸门：弹窗只是确认范围，真正开清还要过闸门。
                    guard engine.authorizeClean() else { return }
                    engine.cleanSelectedApps { message in
                        cleanResultMessage = message
                        showCleanResult = true
                    }
                }
                Button("取消", role: .cancel) {
                    engine.confirmationGate.cancel()
                }
            } message: {
                Text("将清理已选 \(engine.selectedBundleIDs.count) 个应用的 Library/Caches 与 tmp，预计释放 \(sizeText(engine.selectedBytes))。只删这两处可再生成的缓存，不动应用数据本身。")
            }
            .alert("清理完成", isPresented: $showCleanResult) {
                Button("好", role: .cancel) {}
            } message: {
                Text(cleanResultMessage)
            }
            .alert("清理崩溃日志？", isPresented: $showCrashConfirm) {
                Button("清理", role: .destructive) {
                    engine.cleanCrashLogs { message in
                        crashResultMessage = message
                        showCrashResult = true
                    }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将删除 CrashReporter 目录下的 .ips / .crash / .panic / .log 等诊断日志文件。")
            }
            .alert("崩溃日志清理完成", isPresented: $showCrashResult) {
                Button("好", role: .cancel) {}
            } message: {
                Text(crashResultMessage)
            }
            .sheet(isPresented: $showSettings) {
                SettingsView()
                    .environmentObject(AppDumpmgr.shared)
            }
        }
    }

    // MARK: - 概览

    private var summarySection: some View {
        Section {
            if !mgr.sbxready && !mgr.vfsready {
                PlainAlert(
                    title: "还没有系统访问权限",
                    icon: "exclamationmark.triangle.fill",
                    text: "先在「内核读写」页运行漏洞利用并初始化系统，否则读不到应用容器，列表会是空的。",
                    color: .orange
                )
            }
            LabeledContent("可清理") {
                Text(sizeText(engine.totalAvailableBytes))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            LabeledContent("已选") {
                Text("\(engine.selectedBundleIDs.count) 个应用 · \(sizeText(engine.selectedBytes))")
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
            if engine.totalFreedBytes > 0 {
                LabeledContent("累计释放") {
                    Text(sizeText(engine.totalFreedBytes))
                        .monospacedDigit()
                        .foregroundStyle(.green)
                }
            }

            Button {
                guard !engine.selectedBundleIDs.isEmpty else { return }
                showCleanConfirm = true
            } label: {
                HStack(spacing: 8) {
                    if engine.isCleaning {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "trash")
                    }
                    Text(engine.isCleaning ? "正在清理..." : "清理所选应用缓存")
                        .fontWeight(.semibold)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4)
            }
            .buttonStyle(.borderedProminent)
            .disabled(engine.isBusy || engine.selectedBundleIDs.isEmpty)
        } header: {
            HeaderLabel(text: "清理范围", icon: "sparkles")
        } footer: {
            Text("只清理每个应用容器里的 Library/Caches 与 tmp 两个可再生成目录；正在被保护目录占用的子目录会自动跳过。需要先运行漏洞利用并初始化系统（或 VFS）才能读到容器。")
        }
    }

    // MARK: - 崩溃日志

    private var crashLogSection: some View {
        Section {
            if let summary = engine.crashSummary {
                LabeledContent("崩溃 / 诊断日志") {
                    Text("\(summary.fileCount) 个 · \(sizeText(summary.bytes))")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Button(role: .destructive) {
                    showCrashConfirm = true
                } label: {
                    HStack(spacing: 8) {
                        if engine.isCrashBusy {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "trash")
                        }
                        Text("清理崩溃日志")
                        Spacer()
                    }
                }
                .disabled(summary.fileCount == 0 || engine.isCrashBusy)
            } else {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("正在统计崩溃日志...")
                        .foregroundStyle(.secondary)
                }
            }
        } header: {
            HeaderLabel(text: "崩溃日志", icon: "exclamationmark.triangle")
        } footer: {
            Text("只删除 CrashReporter 下的诊断日志（.ips/.crash/.panic/.log），符号链接与目录外的文件一律拒绝。")
        }
    }

    // MARK: - 应用列表

    private var applicationsSection: some View {
        Section {
            if engine.records.isEmpty {
                emptyState
            } else if visibleRecords.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 28, weight: .light))
                        .foregroundStyle(.secondary)
                    Text("没有匹配的应用")
                        .font(.subheadline.weight(.semibold))
                    Text("换个关键词再试试。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 18)
            } else {
                ForEach(visibleRecords) { record in
                    Button {
                        engine.toggleSelection(record.id)
                    } label: {
                        row(record)
                    }
                    .buttonStyle(.plain)
                    .disabled(engine.isCleaning)
                }
            }
        } header: {
            HStack(spacing: 8) {
                Text("应用（\(visibleRecords.count)）")
                Spacer()
                if engine.isScanning {
                    ProgressView()
                        .controlSize(.mini)
                    Text("已扫描 \(engine.scannedAppCount)")
                        .monospacedDigit()
                }
            }
        } footer: {
            if engine.records.contains(where: { !$0.isIdentified }) {
                Text("带锁图标的是无法识别出 bundle id 的容器（例如残留数据），只显示大小，不能清理。")
            } else if !engine.records.isEmpty {
                Text("点一行即可勾选。大小取 Library/Caches 与 tmp 的可删除字节。")
            }
        }
    }

    private func row(_ record: CleanerAppRecord) -> some View {
        HStack(spacing: 10) {
            icon(for: record.app, locked: !record.isIdentified)

            VStack(alignment: .leading, spacing: 2) {
                Text(record.app.displayName)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(record.app.bundleID)
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer(minLength: 8)

            Text(sizeText(record.usage.totalBytes))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)

            Image(systemName: record.isIdentified
                  ? (engine.selectedBundleIDs.contains(record.id) ? "checkmark.circle.fill" : "circle")
                  : "lock.circle")
                .font(.system(size: 20, weight: .medium))
                .foregroundStyle(
                    record.isIdentified && engine.selectedBundleIDs.contains(record.id)
                        ? Color.accentColor
                        : Color.secondary
                )
        }
        .contentShape(Rectangle())
        .padding(.vertical, 3)
    }

    private func icon(for app: InstalledApp, locked: Bool) -> some View {
        Group {
            if let image = app.icon {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(Color.secondary.opacity(0.15))
                    Image(systemName: locked ? "questionmark.folder" : "app.dashed")
                        .font(.system(size: 18, weight: .regular))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(width: 38, height: 38)
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            if engine.isScanning {
                ProgressView()
                Text("正在扫描应用容器...")
                    .font(.subheadline.weight(.semibold))
                Text("已扫描 \(engine.scannedAppCount) 个")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            } else {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 28, weight: .light))
                    .foregroundStyle(.secondary)
                Text("没有可清理的缓存")
                    .font(.subheadline.weight(.semibold))
                Text("当前所有应用容器的 Library/Caches 与 tmp 都是空的。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button("重新扫描") { engine.reload(refreshLaunchServices: true) }
                    .buttonStyle(.bordered)
                    .padding(.top, 4)
            }
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
    }

    private var statusBar: some View {
        HStack(spacing: 10) {
            ProgressView()
                .controlSize(.small)
            Text(engine.cleaningProgressText.isEmpty
                 ? (engine.isScanning ? "正在扫描应用容器..." : "正在清理...")
                 : engine.cleaningProgressText)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
    }

    // MARK: - 工具栏

    @ToolbarContentBuilder
    private var toolbarContent: some ToolbarContent {
        ToolbarItemGroup(placement: .topBarTrailing) {
            Menu {
                Button {
                    engine.selectAllVisible(visibleBundleIDs)
                } label: {
                    Label(searchText.isEmpty ? "全选" : "全选搜索结果", systemImage: "checkmark.circle")
                }
                .disabled(allVisibleSelected)

                Button {
                    engine.clearSelection()
                } label: {
                    Label("取消全选", systemImage: "circle")
                }
                .disabled(engine.selectedBundleIDs.isEmpty)
            } label: {
                Image(systemName: "checklist")
            }
            .disabled(engine.isBusy || engine.records.isEmpty)

            Menu {
                Picker("排序", selection: $sortOrderRaw) {
                    Label("从大到小", systemImage: "arrow.down").tag(CleanerSortOrder.largestFirst.rawValue)
                    Label("从小到大", systemImage: "arrow.up").tag(CleanerSortOrder.smallestFirst.rawValue)
                }
            } label: {
                Image(systemName: "arrow.up.arrow.down")
            }
            .disabled(engine.isBusy)

            Button {
                engine.reload(refreshLaunchServices: true)
            } label: {
                if engine.isScanning {
                    ProgressView()
                } else {
                    Image(systemName: "arrow.clockwise")
                }
            }
            .disabled(engine.isBusy)
        }
        ToolbarItem(placement: .topBarLeading) {
            Button {
                showSettings = true
            } label: {
                Image(systemName: "gear")
            }
        }
    }

    private func sizeText(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}

#Preview {
    CleanerView()
}
