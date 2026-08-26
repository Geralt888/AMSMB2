//
//  CreateOptionsTests.swift
//  AMSMB2
//
//  Created by Amir Abbas on 2026/4/22.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import XCTest
#if canImport(System)
import System
#else
import SystemPackage
#endif
@testable import AMSMB2

final class CreateOptionsTests: XCTestCase {
    func testO_SYNCAloneEmitsNoIntermediateBuffering() {
        let opts = SMB2FileHandle.CreateOptions(options: .sync)
        XCTAssertTrue(opts.contains(.noIntermediateBuffering),
                      "O_SYNC on a non-directory open should set .noIntermediateBuffering")
        XCTAssertFalse(opts.contains(.directoryFile))
    }

    func testO_DIRECTORYAloneSetsDirectoryFileWithoutBuffering() {
        let opts = SMB2FileHandle.CreateOptions(options: .directory)
        XCTAssertTrue(opts.contains(.directoryFile))
        XCTAssertFalse(opts.contains(.noIntermediateBuffering))
    }

    func testO_SYNCWithO_DIRECTORYSuppressesNoIntermediateBuffering() {
        // 调用方可以先使用同步选项，再根据 stat 结果加入目录选项。
        // 目录不能携带 FILE_NO_INTERMEDIATE_BUFFERING，否则 Windows 会拒绝 CREATE。
        let options: FileDescriptor.OpenOptions = [.sync, .directory]
        let opts = SMB2FileHandle.CreateOptions(options: options)
        XCTAssertTrue(opts.contains(.directoryFile),
                      "O_DIRECTORY should still set .directoryFile")
        XCTAssertFalse(opts.contains(.noIntermediateBuffering),
                       "O_SYNC must not set .noIntermediateBuffering when O_DIRECTORY is also set (MS-FSCC §2.1.5.1)")
    }

    func testO_SYMLINKSetsOpenReparsePoint() {
        let opts = SMB2FileHandle.CreateOptions(options: .symlink)
        XCTAssertTrue(opts.contains(.openReparsePoint))
        XCTAssertFalse(opts.contains(.directoryFile))
    }
}
