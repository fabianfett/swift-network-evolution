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

// Availability due to Swift's `Span` type
@available(anyAppleOS 26, *)
extension Array {
    package init(copying span: Span<Element>, maxCount: Int) {
        let copyCount = Swift.min(span.count, maxCount)
        self.init(unsafeUninitializedCapacity: copyCount) { (buffer, count) in
            for i in 0..<copyCount {
                buffer.initializeElement(at: i, to: span[i])
            }
            count = copyCount
        }
    }
}

// Availability due to Swift's `RawSpan` type
@available(macOS 10.14.4, iOS 12.2, tvOS 12.2, watchOS 5.2, *)
extension Array where Element == UInt8 {
    /// Copies the bytes of the given raw span into this array.
    ///
    /// The span must contain exactly `count` bytes.
    package init(copying bytes: RawSpan) {
        self.init(unsafeUninitializedCapacity: bytes.byteCount) { buffer, initializedCount in
            for i in 0..<bytes.byteCount {
                buffer[i] = bytes[i]
            }
            initializedCount += bytes.byteCount
        }
    }
}
