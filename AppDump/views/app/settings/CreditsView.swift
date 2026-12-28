//
//  CreditsView.swift
//  AppDump
//
//  Created by lunginspector on 5/9/26.
//

import SwiftUI

struct CreditsView: View {
    var body: some View {
        NavigationStack {
            List {
                LinkCreditCell(name: "Ping-2o", description: "lara-f2 分支维护者", url: "https://github.com/Ping-2o/lara-f2") {
                    LinkCreditIcon(url: "https://github.com/Ping-2o.png")
                }
                LinkCreditCell(name: "roooot", description: "lara 开发者", url: "https://github.com/rooootdev") {
                    LinkCreditIcon(url: "https://github.com/rooootdev.png")
                }
                LinkCreditCell(name: "wh1te4ever", description: "制作内核漏洞利用辅助工具", url: "https://github.com/wh1te4ever") {
                    LinkCreditIcon(url: "https://github.com/wh1te4ever.png")
                }
                LinkCreditCell(name: "Taylor eDward", description: "砸壳 AB、应用降级、阻止更新、去除限制、钥匙串", url: "https://github.com/yAngbin1108") {
                    LinkCreditIcon(url: "https://github.com/yAngbin1108.png")
                }
                LinkCreditCell(name: "Famed", description: "内核利用链、进程管理、修复写权限、修复思路", url: "https://github.com/nssxhtq4qs-blip") {
                    LinkCreditIcon(url: "https://github.com/nssxhtq4qs-blip.png")
                }
                LinkCreditCell(name: "Duy Tran", description: "RemoteCall 相关改进与功能", url: "https://github.com/khanhduytran0") {
                    LinkCreditIcon(url: "https://github.com/khanhduytran0.png")
                }
                LinkCreditCell(name: "AppInstalleriOS", description: "在偏移量等方面提供了帮助", url: "https://github.com/AppInstalleriOSGH") {
                    LinkCreditIcon(url: "https://github.com/AppInstalleriOSGH.png")
                }
                LinkCreditCell(name: "lunginspector", description: "前端重写", url: "https://github.com/lunginspector") {
                    LinkCreditIcon(url: "https://github.com/lunginspector.png")
                }
                LinkCreditCell(name: "neon", description: "Respring 脚本、zipmgr、修复 Passcode 主题并新增应用解密", url: "https://github.com/neonmodder123") {
                    LinkCreditIcon(url: "https://github.com/neonmodder123.png")
                }
                LinkCreditCell(name: "hxhlb", description: "多项 bug 修复", url: "https://github.com/hxhlb") {
                    LinkCreditIcon(url: "https://github.com/hxhlb.png")
                }
                LinkCreditCell(name: "hseons", description: "WQManager 作者 · 清理器安全策略、三阶段确认闸门与测量预算制设计", url: "https://github.com/hseons/WQManager") {
                    LinkCreditIcon(url: "https://github.com/hseons.png")
                }
                LinkCreditCell(name: "Kianuni", description: "Erosion-CN 作者 · 累计释放历史与受保护应用名单的参考", url: "https://github.com/Kianuni/Erosion-CN") {
                    LinkCreditIcon(url: "https://github.com/Kianuni.png")
                }
                LinkCreditCell(name: "jailbreak.party", description: "Erosion 作者 · 广告锁目录标记（.erosion_adlock）来源", url: "https://github.com/jailbreakdotparty/Erosion") {
                    LinkCreditIcon(url: "https://github.com/jailbreakdotparty.png")
                }
                LinkCreditCell(name: "Terminus", description: "Terminus 漏洞利用仓库（ANE F2 内核读写）", url: "https://github.com/Revealer-team/Terminus") {
                    LinkCreditIcon(url: "https://github.com/Revealer-team.png")
                }
            }
            .navigationTitle("致谢")
        }
    }
}
