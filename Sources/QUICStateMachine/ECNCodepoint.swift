//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of Swift project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//


/// The Explicit Congestion Notification codepoint of an IP packet (RFC 3168 Section 5).
///
/// SwiftNetwork's `IPProtocol.ECN` is this type.
@_spi(Essentials)
@available(Network 0.1.0, *)
public enum ECNCodepoint: UInt8 {
    /// Non-ECN-capable transport.
    case nonECT = 0
    /// ECN-capable transport (0).
    case ect0 = 1
    /// ECN-capable transport (1).
    case ect1 = 2
    /// Congestion experienced.
    case ce = 3

    package init(_ rawValue: UInt8) {
        switch rawValue {
        case 0:
            self = .nonECT
        case 1:
            self = .ect0
        case 2:
            self = .ect1
        case 3:
            self = .ce
        default:
            self = .nonECT
        }
    }
}
