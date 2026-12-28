//
//  ios27route.swift
//  AppDump
//
//  iOS 27（ANE F2）支持范围判断。
//
//    - 27.0 ～ 27.2.1：ANE F2 可利用区间（是否有可用偏移由签名 profile 决定，
//      无 profile 一律 fail closed，不做机型白名单）。
//    - 27.3 及以上：不可用（27.3b1 起 plane-id 范围检查修复了 ANE 漏洞，
//      27.2/27.3 又分别修了 decmpfs 与 LZFSE 的 KASLR 泄漏）。
//

import Foundation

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
}
