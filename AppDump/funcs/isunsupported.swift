//
//  isunsupported.swift
//  AppDump
//
//  Created by ruter on 30.03.26.
//
//  test-27（ANE F2 版）支持范围：
//    - iOS 27.0 ～ 27.2.1（27.3 起漏洞与 KASLR 泄漏点均已修复）
//    - 不再用机型白名单 / hasmie() 拦截：A19+（MIE）对数据型 ANE 读写字面量同样
//      有效，是否有可用偏移完全看签名 profile 是否覆盖（fail closed）。
//

import UIKit
import Darwin

func devicemachine() -> String {
    var sysinfo = utsname()
    uname(&sysinfo)

    let mirror = Mirror(reflecting: sysinfo.machine)
    return mirror.children.reduce("") { identifier, element in
        guard let value = element.value as? Int8, value != 0 else { return identifier }
        return identifier + String(UnicodeScalar(UInt8(value)))
    }
}

func isunsupported() -> Bool {
    // 27.0 ～ 27.2.1 之外一律不支持（27.3+ 已修复 ANE plane-id 漏洞与泄漏点）。
    if !ios27route.osVersionEligible() {
        return true
    }

    if isdebugged() {
        return true
    }

    return false
}
