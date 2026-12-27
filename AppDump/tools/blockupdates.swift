//
//  blockupdates.swift
//  AppDump
//
//  阻止 App Store 更新（UI 与状态管理层）。
//
//  真正的"阻止"动作由 kexploit/kcblock.m 在 installd 进程内完成：
//  在 .app 的父目录下建立名为 com.apple.mobileinstallation.placeholder
//  的目录并把权限设为 0000，安装服务看到后就会跳过该应用的更新。
//
//  这里只负责：
//    • 把 bundleID 换算成 placeholder 完整路径
//    • 判断当前是否已被阻止（目录是否存在）
//    • 调用 kcb_apply 并汇报结果
//
//  ⚠️ 修改记录（v2）：原来的实现只要 kcb_apply 返回 0 就当作成功，但
//  remote call 的超时、mkdir/chmod 失败、路径已存在为普通文件等情况都会
//  让"调用发出去了"和"目录真的建成了"不一致 —— 于是 UI 显示已阻止，
//  实际 App Store 照样更新。现在每次执行后都会**回读文件系统校验**，
//  校验不过还会降级为自己进程（沙盒已逃逸）直接创建，并把真实结果写进
//  日志和返回值。
//

import Foundation

enum blockupdates {

    /// placeholder 目录名
    static let placeholderName = "com.apple.mobileinstallation.placeholder"

    private static func log(_ m: String) { AppDumpmgr.shared.logmsg("(block) \(m)") }

    // MARK: - 状态

    private static let defaultsKey = "AppDump.blockedUpdates"

    /// 已知被阻止的 bundleID（用于 UI 徽章）
    static func blockedList() -> [String] {
        (UserDefaults.standard.array(forKey: defaultsKey) as? [String]) ?? []
    }

    private static func setBlocked(_ list: [String]) {
        UserDefaults.standard.set(list, forKey: defaultsKey)
    }

    // MARK: - 路径换算

    /// .app 的父目录 —— placeholder 就建在这一层
    private static func placeholderPath(forBundlePath bundlePath: String) -> String? {
        guard !bundlePath.isEmpty else { return nil }
        let parent = (bundlePath as NSString).deletingLastPathComponent
        guard !parent.isEmpty else { return nil }
        return parent + "/" + placeholderName
    }

    private static func bundlePath(for bundleid: String) -> String? {
        vfsfs.listappbundles().first { $0.bundleid == bundleid }?.path
    }

    // MARK: - 回读校验

    /// 直接问文件系统：这个路径现在存在吗？（FileManager 失败时用 vfs 列父目录兜底）
    private static func exists(_ path: String, isDirHint: Bool = true) -> Bool {
        if FileManager.default.fileExists(atPath: path) { return true }
        guard AppDumpmgr.shared.vfsready else { return false }
        let parent = (path as NSString).deletingLastPathComponent
        let name = (path as NSString).lastPathComponent
        guard let entries = AppDumpmgr.shared.vfslistdir(path: parent) else { return false }
        return entries.contains { $0.name == name }
    }

    private static func permissions(of path: String) -> Int? {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let n = attrs[.posixPermissions] as? NSNumber else { return nil }
        return n.intValue
    }

    /// 真正判断"是否处于期望状态"
    private static func verify(_ path: String, blocked: Bool) -> Bool {
        if !blocked { return !exists(path) }
        guard exists(path) else { return false }
        // 目录存在但权限没设成 0000：安装服务通常仍会当成普通目录，无效
        if let perm = permissions(of: path), perm != 0 {
            log("校验：\(path) 存在但权限是 0\(String(perm, radix: 8))，不是 0000")
            return false
        }
        return true
    }

    /// 该应用当前是否已被阻止（目录存在）
    static func isBlocked(bundleid: String) -> Bool {
        guard let bp = bundlePath(for: bundleid),
              let ph = placeholderPath(forBundlePath: bp) else { return false }
        return exists(ph)
    }

    // MARK: - 执行

    static func block(_ bundleids: [String]) -> (ok: [String], failed: [String], message: String) {
        run(bundleids, block: true)
    }

    static func unblock(_ bundleids: [String]) -> (ok: [String], failed: [String], message: String) {
        run(bundleids, block: false)
    }

    /// 降级方案：不经过 installd，直接用本进程（沙盒已逃逸）操作文件系统。
    /// 返回值逐项说明是否达到期望状态。
    private static func directApply(_ paths: [String], block: Bool) -> [Bool] {
        let fm = FileManager.default
        for p in paths {
            if block {
                if !exists(p) {
                    do {
                        try fm.createDirectory(atPath: p,
                                               withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o000])
                        log("直接创建成功：\(p)")
                    } catch {
                        log("直接创建失败：\(p) — \(error.localizedDescription)")
                        continue
                    }
                } else {
                    do {
                        try fm.setAttributes([.posixPermissions: 0o000], ofItemAtPath: p)
                    } catch {
                        log("直接 chmod 失败：\(p) — \(error.localizedDescription)")
                    }
                }
            } else {
                if exists(p) {
                    try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: p)
                    do { try fm.removeItem(atPath: p) }
                    catch { log("直接删除失败：\(p) — \(error.localizedDescription)") }
                }
            }
        }
        let result = paths.map { verify($0, blocked: block) }
        log("直接操作结果：\(result.filter { $0 }.count)/\(paths.count) 生效")
        return result
    }

    private static func run(_ bundleids: [String], block: Bool) -> (ok: [String], failed: [String], message: String) {
        guard AppDumpmgr.shared.sbxready || AppDumpmgr.shared.vfsready else {
            return ([], bundleids, "请先初始化系统（需要沙盒逃逸读取应用目录）")
        }
        guard AppDumpmgr.shared.dsready else {
            return ([], bundleids, "内核读写未就绪，请先运行漏洞利用")
        }

        var paths: [String] = []
        var resolved: [String] = []
        var failed: [String] = []
        var detail: [String] = []

        for bid in bundleids {
            guard let bp = bundlePath(for: bid),
                  let ph = placeholderPath(forBundlePath: bp) else {
                failed.append(bid)
                detail.append("\(bid)：找不到应用目录")
                continue
            }
            paths.append(ph)
            resolved.append(bid)
        }

        guard !paths.isEmpty else {
            return ([], failed, "没有可处理的路径\n" + detail.prefix(4).joined(separator: "\n"))
        }

        log("开始 \(block ? "阻止" : "恢复") \(paths.count) 项")
        paths.forEach { log("  目标：\($0)") }
        let rc = kcb_apply(paths, block, nil)

        // 不管 rc 是多少，都以文件系统的真实状态为准。
        // rc 只说明"内核通道有没有走通"，不能说明目录真的建成了。
        var flags = paths.map { verify($0, blocked: block) }
        var via = "内核"
        if flags.contains(false) {
            log("内核通道未全部生效（rc=\(rc)），改用本进程直接写入")
            flags = directApply(paths, block: block)
            via = "直接写入"
        }

        let good = zip(resolved, flags).filter { $0.1 }.map { $0.0 }
        let bad = zip(resolved, flags).filter { !$0.1 }.map { $0.0 }
        failed.append(contentsOf: bad)
        updateState(good, blocked: block)

        if bad.isEmpty {
            return (good, failed, block
                    ? "已阻止 \(good.count) 个应用的更新（\(via)）"
                    : "已恢复 \(good.count) 个应用的更新（\(via)）")
        }

        // 一项都没生效：把可能的原因说清楚，别让用户以为成功
        if good.isEmpty {
            var why = "未能生效（rc=\(rc)）。"
            if rc == 2 { why += "\n无法附着 installd：请到 App Store 点任意 App 的「获取」唤醒后再试。" }
            why += "\n\n已尝试内核通道 + 本进程直接写入均失败。请到日志里看 (block) 开头的记录。"
            return (good, failed, why)
        }
        return (good, failed,
                "只有 \(good.count)/\(resolved.count) 项生效（\(via)）。\n未生效：\n"
                + bad.prefix(4).joined(separator: "\n"))
    }

    private static func updateState(_ ids: [String], blocked: Bool) {
        var set = Set(blockedList())
        for b in ids {
            if blocked { set.insert(b) } else { set.remove(b) }
        }
        setBlocked(Array(set))
    }
}
