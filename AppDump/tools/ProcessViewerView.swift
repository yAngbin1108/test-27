//
//  ProcessViewerView.swift
//  AppDump
//
//  「进程管理」：用户态进程查看器。
//  数据来自 MetricMeasurement 的 stackshot（只读，不需要内核权限，也不启动漏洞）。
//

import SwiftUI
import UIKit

/// 以 sheet 方式展示用户态 Process Viewer（自带 UINavigationController）。
struct ProcessViewerScreen: UIViewControllerRepresentable {
    @Binding var isPresented: Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> UINavigationController {
        let vc = AppDump27ProcessViewerController(style: .insetGrouped)
        let nav = UINavigationController(rootViewController: vc)
        vc.navigationItem.leftBarButtonItem = UIBarButtonItem(
            title: "完成",
            style: .done,
            target: context.coordinator,
            action: #selector(Coordinator.close)
        )
        return nav
    }

    func updateUIViewController(_ uiViewController: UINavigationController, context: Context) {}

    final class Coordinator: NSObject {
        private let parent: ProcessViewerScreen
        init(_ parent: ProcessViewerScreen) { self.parent = parent }
        @objc func close() { parent.isPresented = false }
    }
}
