//
//  ios27route.swift
//  AppDump
//
//  iOS 27 (ANE F2) 的“版本/能力分流”判断 —— 纯判断逻辑，不启用任何漏洞路径。
//
//  设计：
//    - 26.0.1 及以下：沿用 darksword（legacy）路径，**本文件不参与**，
//      `isunsupported()` 保持原样，26 路径零改动。
//    - 27.0 ～ 27.2.1：候选 ANE F2 路径；但只有拿到该 machine+build 的有效
//      签名 profile 才算“可用”（无 profile 一律 fail closed，不做机型白名单）。
//    - 27.3 及以上：此链不可用（27.3b1 起 plane-id 范围检查修复了 ANE 漏洞，
//      27.2/27.3 又分别修了 decmpfs 与 LZFSE 的 KASLR 泄漏），直接 unsupported。
//
//  目前阶段（test-27 离线准备）：
//    这里只提供判断函数；`isunsupported()` 尚未接入，F2 原语也尚未接线，
//    所以本仓库构建出的 App 行为与 test@main 完全一致。
//

import Foundation

enum IOS27Route: String {
    /// iOS 16.0 ～ 26.0.1：现有 darksword 路径。
    case legacy
    /// iOS 27.0 ～ 27.2.1 且有有效签名 profile：未来走 ANE F2 / libkrw。
    case f2
    /// 其它（含 27.3+、无 profile、调试器附加等）：不支持。
    case unsupported
}

enum ios27route {

    /// 该链可利用的 iOS 版本区间（含端点）。
    static let firstSupported = OperatingSystemVersion(majorVersion: 27, minorVersion: 0, patchVersion: 0)
    static let lastSupported  = OperatingSystemVersion(majorVersion: 27, minorVersion: 2, patchVersion: 1)

    static func currentVersion() -> OperatingSystemVersion {
        ProcessInfo.processInfo.operatingSystemVersion
    }

    static func compare(_ a: OperatingSystemVersion, _ b: OperatingSystemVersion) -> Int {
        if a.majorVersion != b.majorVersion { return a.majorVersion < b.majorVersion ? -1 : 1 }
        if a.minorVersion != b.minorVersion { return a.minorVersion < b.minorVersion ? -1 : 1 }
        if a.patchVersion != b.patchVersion { return a.patchVersion < b.patchVersion ? -1 : 1 }
        return 0
    }

    /// 版本是否落在 ANE F2 可利用区间（27.0 ～ 27.2.1）。
    static func osVersionEligible(_ v: OperatingSystemVersion = ios27route.currentVersion()) -> Bool {
        compare(v, firstSupported) >= 0 && compare(v, lastSupported) <= 0
    }

    /// 27.3+：此链明确不可用（漏洞与 KASLR 泄漏均已修复）。
    static func isFixedVersion(_ v: OperatingSystemVersion = ios27route.currentVersion()) -> Bool {
        v.majorVersion > 27 || (v.majorVersion == 27 && compare(v, lastSupported) > 0)
    }

    /// 仅看**已缓存**的签名 profile（不联网），适合启动时同步判断。
    static func hasCachedProfile(machine: String = IOS27ProfileStore.currentMachine,
                                 build: String = IOS27ProfileStore.currentBuild) -> Bool {
        IOS27ProfileStore.loadCached(machine: machine, build: build) != nil
    }

    /// 综合分流：
    ///   - 16.0 ～ 26.0.1 → legacy（仍由原 `isunsupported()` 决定是否可用）
    ///   - 27.0 ～ 27.2.1 → 有缓存/可取到 profile 才 f2，否则 unsupported
    ///   - 其它 → unsupported
    static func route(allowNetwork: Bool = false) -> IOS27Route {
        let v = currentVersion()
        if v.majorVersion < 27 {
            // 16.0 ～ 26.x 的细分（26.0.2+ 等）仍由 isunsupported() 负责。
            return .legacy
        }
        guard osVersionEligible(v) else { return .unsupported }
        if hasCachedProfile() { return .f2 }
        guard allowNetwork, IOS27ProfileStore.load() != nil else { return .unsupported }
        return .f2
    }

    /// 调试用的一行摘要（不含敏感信息）。
    static func describe() -> String {
        let v = currentVersion()
        let r = route(allowNetwork: false)
        return "iOS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion) "
            + "machine=\(IOS27ProfileStore.currentMachine) build=\(IOS27ProfileStore.currentBuild) "
            + "route=\(r.rawValue) cachedProfile=\(hasCachedProfile() ? 1 : 0)"
    }
}
