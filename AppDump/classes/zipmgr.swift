//
//  zipmgr.swift
//  AppDump
//
//  Created by neonmodder123 on 17/05/2026.
//

import Foundation
import zlib

private let cp437Table: [UInt8: String] = [
    0x80: "Ç", 0x81: "ü", 0x82: "é", 0x83: "â", 0x84: "ä", 0x85: "à", 0x86: "å", 0x87: "ç",
    0x88: "ê", 0x89: "ë", 0x8a: "è", 0x8b: "ï", 0x8c: "î", 0x8d: "ì", 0x8e: "Ä", 0x8f: "Å",
    0x90: "É", 0x91: "æ", 0x92: "Æ", 0x93: "ô", 0x94: "ö", 0x95: "ò", 0x96: "û", 0x97: "ù",
    0x98: "ÿ", 0x99: "Ö", 0x9a: "Ü", 0x9b: "ø", 0x9c: "£", 0x9d: "Ø", 0x9e: "₧", 0x9f: "ƒ",
    0xa0: "á", 0xa1: "í", 0xa2: "ó", 0xa3: "ú", 0xa4: "ñ", 0xa5: "Ñ", 0xa6: "ª", 0xa7: "º",
    0xa8: "¿", 0xa9: "⌐", 0xaa: "¬", 0xab: "½", 0xac: "¼", 0xad: "¡", 0xae: "«", 0xaf: "»",
    0xb0: "░", 0xb1: "▒", 0xb2: "▓", 0xb3: "│", 0xb4: "┤", 0xb5: "╡", 0xb6: "╢", 0xb7: "╖",
    0xb8: "╕", 0xb9: "╣", 0xba: "║", 0xbb: "╗", 0xbc: "╝", 0xbd: "╜", 0xbe: "╛", 0xbf: "┐",
    0xc0: "└", 0xc1: "┴", 0xc2: "┬", 0xc3: "├", 0xc4: "─", 0xc5: "┼", 0xc6: "╞", 0xc7: "╟",
    0xc8: "╚", 0xc9: "╔", 0xca: "╩", 0xcb: "╦", 0xcc: "╠", 0xcd: "═", 0xce: "╬", 0xcf: "╧",
    0xd0: "╨", 0xd1: "╤", 0xd2: "╥", 0xd3: "╙", 0xd4: "╘", 0xd5: "╒", 0xd6: "╓", 0xd7: "╫",
    0xd8: "╪", 0xd9: "┘", 0xda: "┌", 0xdb: "█", 0xdc: "▄", 0xdd: "▌", 0xde: "▐", 0xdf: "▀",
    0xe0: "α", 0xe1: "ß", 0xe2: "Γ", 0xe3: "π", 0xe4: "Σ", 0xe5: "σ", 0xe6: "µ", 0xe7: "τ",
    0xe8: "Φ", 0xe9: "Θ", 0xea: "Ω", 0xeb: "δ", 0xec: "∞", 0xed: "φ", 0xee: "ε", 0xef: "∩",
    0xf0: "≡", 0xf1: "±", 0xf2: "≥", 0xf3: "≤", 0xf4: "⌠", 0xf5: "⌡", 0xf6: "÷", 0xf7: "≈",
    0xf8: "°", 0xf9: "∙", 0xfa: "·", 0xfb: "√", 0xfc: "ⁿ", 0xfd: "²", 0xfe: "■", 0xff: " "
]

extension String {
    init(cp437 data: Data) {
        var result = ""
        result.reserveCapacity(data.count)
        for byte in data {
            if byte < 0x80 {
                result.append(Character(UnicodeScalar(byte)))
            } else {
                result.append(cp437Table[byte] ?? "?")
            }
        }
        self = result
    }
}

private let eocdSignature: UInt32 = 0x06054b50
private let cdSignature: UInt32 = 0x02014b50
private let lfhSignature: UInt32 = 0x04034b50

public enum ZipError: Error {
    case corruptArchive(String)
}

private func writeLE16(_ value: UInt16, to data: inout Data) {
    withUnsafeBytes(of: value) { data.append(contentsOf: $0) }
}

private func writeLE32(_ value: UInt32, to data: inout Data) {
    withUnsafeBytes(of: value) { data.append(contentsOf: $0) }
}

private func writeLE64(_ value: UInt64, to data: inout Data) {
    withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
}

/// 分块流式打包：**绝不把整个文件读进内存**。
///
/// 旧实现用 `Data(contentsOf:)` 把每个文件完整读进 `fileEntries` 数组并且
/// 全部驻留到写盘结束 —— 打包 3.9GB 的 App 时峰值内存直接等于整个包体，
/// iOS 的 jetsam 会在几秒内杀掉进程（表现就是"砸到一半闪退"，日志停在
/// 「附属 Mach-O」之后、`ipa saved` 之前）。这里改成：
///   1. 先只登记条目元数据（路径 / 大小 / 是否为目录），内存 O(文件数)；
///   2. 写文件时按 `zipChunkSize` 分块读 → zlib 增量算 CRC32 → 立即写盘；
///   3. 本地头先用占位 CRC 写出，数据写完再 seek 回去补 CRC / 尺寸；
///   4. 单文件 ≥4GB 或偏移 ≥4GB 时自动改用 ZIP64 字段，
///      中央目录/EOCD 越界时补 ZIP64 EOCD + locator，否则 32 位偏移会溢出。
private let zipChunkSize = 1 << 20        // 1 MiB
private let zipU32Max: UInt64 = 0xFFFF_FFFF
private let zipU16Max: UInt64 = 0xFFFF
private let zip64ExtraId: UInt16 = 0x0001
private let zip64EocdSignature: UInt32 = 0x0606_4B50
private let zip64LocatorSignature: UInt32 = 0x0706_4B50

private func crc32Update(_ crc: UInt32, _ data: Data) -> UInt32 {
    data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UInt32 in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return crc }
        let out = crc32(UInt(crc), base, UInt32(truncatingIfNeeded: data.count))
        return UInt32(truncatingIfNeeded: out)
    }
}

private struct zipPendingEntry {
    let name: String
    let url: URL?          // nil = 目录
    let size: UInt64
}

public func createZipArchive(fromDirectory sourceURL: URL, to destinationURL: URL,
                             compressionMethod: UInt16 = 0,
                             progress: ((Double) -> Void)? = nil) throws {
    let mgr = AppDumpmgr.shared
    let fm = FileManager.default
    let resolvedSource = sourceURL.resolvingSymlinksInPath()

    // ── 1. 只登记元数据 ───────────────────────────────────────────────
    guard let enumerator = fm.enumerator(at: resolvedSource,
                                         includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey],
                                         options: [.skipsHiddenFiles]) else {
        let e = "(zip) cannot enumerate source directory"
        mgr.logmsg(e)
        throw ZipError.corruptArchive(e)
    }

    var pending: [zipPendingEntry] = []
    var totalBytes: UInt64 = 0

    for case let fileURL as URL in enumerator {
        let resolvedFile = fileURL.resolvingSymlinksInPath()
        guard let relRange = resolvedFile.path.range(of: resolvedSource.path + "/") else { continue }
        let relPath = String(resolvedFile.path[relRange.upperBound...])

        let vals = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .fileSizeKey])
        if vals?.isDirectory == true {
            pending.append(zipPendingEntry(name: relPath + "/", url: nil, size: 0))
            continue
        }
        let size = UInt64(vals?.fileSize ?? 0)
        totalBytes += size
        pending.append(zipPendingEntry(name: relPath, url: fileURL, size: size))
    }

    mgr.logmsg("(zip) \(pending.count) entries, \(totalBytes / (1024 * 1024)) MB input, streaming")

    guard fm.createFile(atPath: destinationURL.path, contents: nil, attributes: nil) else {
        let e = "(zip) cannot create output file"
        mgr.logmsg(e)
        throw ZipError.corruptArchive(e)
    }
    let fh = try FileHandle(forWritingTo: destinationURL)
    defer { try? fh.close() }

    // 中央目录只存小结构，不存文件内容
    var cdRows: [Data] = []
    var writtenEntries: UInt64 = 0

    // 进度只统计「文件载荷」的字节数，和 totalBytes 的口径一致；
    // 每穿过 32MB 台阶报一次，避免大包时进度条一格一格跳。
    var payloadDone: UInt64 = 0
    var payloadReported: UInt64 = 0
    let progressStep: UInt64 = 32 * 1024 * 1024

    func writeLocalHeader(nameData: Data, crc: UInt32, size: UInt64, offset: UInt64) throws -> UInt64 {
        let needZip64Value = size >= zipU32Max
        var lfh = Data()
        writeLE32(lfhSignature, to: &lfh)
        writeLE16(needZip64Value ? 45 : 20, to: &lfh)          // version needed
        // 0x0800 = 文件名按 UTF-8 解释。以前写的是 0，带中文/emoji 的
        // 资源名在部分解压器（Windows 自带、部分在线工具）里会乱码。
        writeLE16(0x0800, to: &lfh)                             // flags
        writeLE16(compressionMethod, to: &lfh)
        writeLE16(0, to: &lfh)                                  // time
        writeLE16(0, to: &lfh)                                  // date
        writeLE32(crc, to: &lfh)
        writeLE32(needZip64Value ? 0xFFFF_FFFF : UInt32(size), to: &lfh)
        writeLE32(needZip64Value ? 0xFFFF_FFFF : UInt32(size), to: &lfh)
        writeLE16(UInt16(nameData.count), to: &lfh)
        var extra = Data()
        if needZip64Value {
            writeLE16(zip64ExtraId, to: &extra)
            writeLE16(16, to: &extra)
            writeLE64(size, to: &extra)     // uncompressed
            writeLE64(size, to: &extra)     // compressed
        }
        writeLE16(UInt16(extra.count), to: &lfh)

        let headerPos = UInt64(try fh.offset())
        try fh.write(contentsOf: lfh)
        try fh.write(contentsOf: nameData)
        if !extra.isEmpty { try fh.write(contentsOf: extra) }
        return headerPos
    }

    // ── 2. 逐条流式写入 ──────────────────────────────────────────────
    for entry in pending {
        let nameData = entry.name.data(using: .utf8)!
        guard let srcURL = entry.url else {
            // 目录：头里全是 0
            let offset = UInt64(try fh.offset())
            _ = try writeLocalHeader(nameData: nameData, crc: 0, size: 0, offset: offset)
            cdRows.append(makeCentralRow(name: nameData, crc: 0, size: 0, offset: offset,
                                         isDir: true, method: 0))
            writtenEntries += 1
            continue
        }

        let offset = UInt64(try fh.offset())
        let headerPos = try writeLocalHeader(nameData: nameData, crc: 0, size: entry.size, offset: offset)

        var crc: UInt32 = 0
        var written: UInt64 = 0
        do {
            let src = try FileHandle(forReadingFrom: srcURL)
            defer { try? src.close() }
            while true {
                let chunk = try src.read(upToCount: zipChunkSize) ?? Data()
                if chunk.isEmpty { break }
                crc = crc32Update(crc, chunk)
                try fh.write(contentsOf: chunk)
                written += UInt64(chunk.count)

                payloadDone += UInt64(chunk.count)
                if let progress, totalBytes > 0, payloadDone - payloadReported >= progressStep {
                    payloadReported = payloadDone
                    progress(min(Double(payloadDone) / Double(totalBytes), 1.0))
                }
            }
        } catch {
            mgr.logmsg("(zip) read failed \(entry.name): \(error.localizedDescription)")
            throw error
        }

        // 数据写完，回填 CRC + 真实尺寸（stat 的大小可能和实际读出的不一致）
        //
        // ZIP64 的坑：本地头是否带 ZIP64 扩展是「写头之前」用 stat 大小决定的，
        // 如果 stat 偏小、实际写到 ≥4GB，32 位字段根本装不下。以前这里只在
        // 32 位字段里塞 0xFFFFFFFF 就完事，64 位扩展里留的还是占位值 → 包坏。
        // 现在：真的越界就报错不硬凑，并把 64 位字段一起回填。
        if written >= zipU32Max && entry.size < zipU32Max {
            let e = "(zip) \(entry.name) 实际大小 \(written) ≥4GB，但 stat 报 \(entry.size)，本地头没有 ZIP64 扩展可回填"
            mgr.logmsg(e)
            throw ZipError.corruptArchive(e)
        }

        var patch = Data()
        writeLE32(crc, to: &patch)
        writeLE32(entry.size >= zipU32Max ? 0xFFFF_FFFF : UInt32(written), to: &patch)
        writeLE32(entry.size >= zipU32Max ? 0xFFFF_FFFF : UInt32(written), to: &patch)
        _ = try fh.seek(toOffset: headerPos + 14)
        try fh.write(contentsOf: patch)

        if entry.size >= zipU32Max {
            // 本地头布局：30 字节固定头 + 文件名 + 4 字节扩展头(id/长度) + usize/csize
            var sizes = Data()
            writeLE64(written, to: &sizes)
            writeLE64(written, to: &sizes)
            _ = try fh.seek(toOffset: headerPos + 30 + UInt64(nameData.count) + 4)
            try fh.write(contentsOf: sizes)
        }
        _ = try fh.seekToEnd()

        cdRows.append(makeCentralRow(name: nameData, crc: crc, size: written, offset: offset,
                                    isDir: false, method: compressionMethod))
        writtenEntries += 1
    }

    // ── 3. 中央目录 + EOCD ──────────────────────────────────────────
    let cdOffset = UInt64(try fh.offset())
    var cdSize: UInt64 = 0
    for row in cdRows {
        try fh.write(contentsOf: row)
        cdSize += UInt64(row.count)
    }

    let needZip64Eocd = cdOffset >= zipU32Max || cdSize >= zipU32Max || writtenEntries >= zipU16Max

    if needZip64Eocd {
        let z64Pos = UInt64(try fh.offset())
        var rec = Data()
        writeLE32(zip64EocdSignature, to: &rec)
        writeLE64(44, to: &rec)                  // size of remaining record
        writeLE16(45, to: &rec)                  // version made by
        writeLE16(45, to: &rec)                  // version needed
        writeLE32(0, to: &rec)                   // this disk
        writeLE32(0, to: &rec)                   // disk with cd
        writeLE64(writtenEntries, to: &rec)
        writeLE64(writtenEntries, to: &rec)
        writeLE64(cdSize, to: &rec)
        writeLE64(cdOffset, to: &rec)
        try fh.write(contentsOf: rec)

        var loc = Data()
        writeLE32(zip64LocatorSignature, to: &loc)
        writeLE32(0, to: &loc)                   // disk with zip64 eocd
        writeLE64(z64Pos, to: &loc)
        writeLE32(1, to: &loc)                   // total disks
        try fh.write(contentsOf: loc)
    }

    var eocd = Data()
    writeLE32(eocdSignature, to: &eocd)
    writeLE16(0, to: &eocd)
    writeLE16(0, to: &eocd)
    writeLE16(UInt16(min(writtenEntries, zipU16Max)), to: &eocd)
    writeLE16(UInt16(min(writtenEntries, zipU16Max)), to: &eocd)
    writeLE32(cdSize >= zipU32Max ? 0xFFFF_FFFF : UInt32(cdSize), to: &eocd)
    writeLE32(cdOffset >= zipU32Max ? 0xFFFF_FFFF : UInt32(cdOffset), to: &eocd)
    writeLE16(0, to: &eocd)
    try fh.write(contentsOf: eocd)

    let finalSize = (try? fh.offset()) ?? 0
    // 落盘再报完成：大包写完后立刻弹分享/被杀，未 flush 的部分会丢
    try? fh.synchronize()
    progress?(1.0)
    mgr.logmsg("(zip) done: \(finalSize / (1024 * 1024)) MB, \(writtenEntries) entries")
}

/// 中央目录行（只含元数据）
private func makeCentralRow(name: Data, crc: UInt32, size: UInt64, offset: UInt64,
                            isDir: Bool, method: UInt16) -> Data {
    var cd = Data()
    let needZip64Value = size >= zipU32Max || offset >= zipU32Max

    writeLE32(cdSignature, to: &cd)
    writeLE16(needZip64Value ? 45 : 20, to: &cd)     // version made by
    writeLE16(needZip64Value ? 45 : 20, to: &cd)     // version needed
    writeLE16(0x0800, to: &cd)                       // flags：UTF-8 文件名
    writeLE16(method, to: &cd)
    writeLE16(0, to: &cd)
    writeLE16(0, to: &cd)
    writeLE32(crc, to: &cd)
    writeLE32(needZip64Value ? 0xFFFF_FFFF : UInt32(size), to: &cd)
    writeLE32(needZip64Value ? 0xFFFF_FFFF : UInt32(size), to: &cd)
    writeLE16(UInt16(name.count), to: &cd)

    var extra = Data()
    if needZip64Value {
        writeLE16(zip64ExtraId, to: &extra)
        writeLE16(24, to: &extra)
        writeLE64(size, to: &extra)
        writeLE64(size, to: &extra)
        writeLE64(offset, to: &extra)
    }
    writeLE16(UInt16(extra.count), to: &cd)
    writeLE16(0, to: &cd)                            // comment len
    writeLE16(0, to: &cd)                            // disk start
    writeLE16(0, to: &cd)                            // internal attrs
    writeLE32(isDir ? 0x41ED_0000 : 0x81A4_0000, to: &cd)
    writeLE32(offset >= zipU32Max ? 0xFFFF_FFFF : UInt32(offset), to: &cd)
    cd.append(name)
    if !extra.isEmpty { cd.append(extra) }
    return cd
}
